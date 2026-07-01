//! The OpenAI-compatible gateway (`/v1/...`) — Relay's OWN bearer-key auth surface.
//!
//! This subtree is `auth=public` at the Sluice gateway (an SDK/`curl` client cannot speak the
//! browser OIDC/cookie SSO), so Relay authenticates every `/v1` call itself against a minted API
//! key (`Authorization: Bearer <relay key>`, verified by SHA-256 against `api_keys.key_hash`).
//! Missing/invalid/revoked keys get a `401` OpenAI-style error envelope.
//!
//! `POST /v1/chat/completions` then: (1) per-key token-bucket rate limit (`429` on trip);
//! (2) per-key monthly budget precheck (`429 budget_exceeded`); (3) response cache keyed by
//! sha256(model+messages) — a hit returns the cached body and logs `cached=true`; (4) a miss
//! forwards to the configured upstream (or, with none, serves the deterministic offline STUB).
//! A `stream:true` request shares steps 1–2 verbatim, then bypasses the cache and passes the
//! upstream SSE bytes through UNBUFFERED (teed for usage accounting) — see [`stream_completion`].
//! Every served request is logged (no prompt text) and emits a non-blocking `relay.request`
//! audit event.

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use serde_json::json;

use crate::audit::AuditEvent;
use crate::gateway::{self, ChatRequest, Completion, EmbeddingRequest};
use crate::model::{ApiKey, CacheEntry, RequestLog};
use crate::{now_secs, random_alnum, AppState};

/// `POST /v1/chat/completions` — the audited, cached, rate-limited completion endpoint.
pub async fn chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // --- 1. own bearer-key auth --------------------------------------------
    let key = match authenticate(&state, &headers).await {
        Ok(k) => k,
        Err(resp) => return resp,
    };

    // --- 2. per-key rate limit ---------------------------------------------
    if !state.rate.allow(&key.id) {
        state.audit.emit(AuditEvent::warning(
            "relay.rate_limited",
            &key.id,
            "chat.completions",
            "per-key token bucket empty",
        ));
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_exceeded",
            "Rate limit exceeded for this API key. Slow down and retry.",
        );
    }

    // --- 2b. per-key monthly budget ----------------------------------------
    // Only when a budget is set on the key (the default unlimited key skips the extra rollup).
    // Reuses the request log's estimated cost pipeline: sum this month's tokens + USD and refuse
    // once EITHER configured cap is reached. Fails OPEN on a store error (never blocks on an
    // infra hiccup — the same posture as the cache-miss path).
    if let Some(resp) = enforce_budget(&state, &key).await {
        return resp;
    }

    // --- 3. parse the OpenAI request body ----------------------------------
    let req: ChatRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                &format!("Malformed request body: {e}"),
            )
        }
    };
    if req.model.trim().is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "`model` is required.",
        );
    }
    if req.messages.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "`messages` must contain at least one message.",
        );
    }

    let prompt_hash = gateway::prompt_hash(&req.model, &req.messages, req.temperature, req.max_tokens);

    // --- 3b. streaming branch (additive) -----------------------------------
    // Only when the client asked for `stream:true`. Auth, rate limit, and the BUDGET PRECHECK all
    // ran above — shared with (and ordered exactly like) the non-streaming path, so an exhausted
    // budget is refused 429 BEFORE any upstream contact. The non-streaming path below stays
    // byte-for-byte unchanged; the streaming path bypasses the cache (see stream_completion).
    if req.stream == Some(true) {
        return stream_completion(&state, &key, &req, &prompt_hash).await;
    }

    // --- 4. cache lookup (TTL-aware; a stale row is evicted so the miss below refreshes it) ---
    if let Some(hit) = fresh_cache(&state, &prompt_hash).await {
        let prompt_tokens = gateway::prompt_token_estimate(&req.messages);
        log_and_audit(&state, &key, &req.model, &prompt_hash, prompt_tokens, 0, true).await;
        return json_body(hit.response_body);
    }

    // --- 5. miss: forward upstream, or serve the offline stub --------------
    let completion = match &state.config.upstream {
        Some(upstream) => match gateway::forward_upstream(&state.http, upstream, &req).await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "upstream forward failed");
                state.audit.emit(AuditEvent::warning(
                    "relay.upstream_error",
                    &key.id,
                    &req.model,
                    "upstream forward failed",
                ));
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    "The configured upstream model gateway is unavailable.",
                );
            }
        },
        None => gateway::stub_completion(&req.model, &req.messages),
    };

    // Cache the completion (first writer wins) so identical future prompts are served from cache.
    let Completion {
        body: response_body,
        prompt_tokens,
        completion_tokens,
    } = completion;
    if let Err(e) = state
        .store
        .put_cache(&CacheEntry {
            prompt_hash: prompt_hash.clone(),
            model: req.model.clone(),
            response_body: response_body.clone(),
            created_at: now_secs(),
        })
        .await
    {
        tracing::warn!(error = %e, "cache write failed (response still served)");
    }

    log_and_audit(
        &state,
        &key,
        &req.model,
        &prompt_hash,
        prompt_tokens,
        completion_tokens,
        false,
    )
    .await;
    json_body(response_body)
}

/// `POST /v1/embeddings` (OpenAI-compatible) — the audited, rate-limited embeddings endpoint.
///
/// Shares the SAME pipeline as `chat_completions`: own bearer-key auth, per-key rate limit,
/// per-key monthly budget, request-log row, and non-blocking `relay.request` audit event. With no
/// upstream configured it serves a DETERMINISTIC offline stub embedding (local feature-hashing,
/// L2-normalized); when an upstream is configured it forwards verbatim. Embeddings are not cached
/// (each vector is cheap + deterministic locally, and passthrough usage is authoritative).
pub async fn embeddings(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // --- 1. own bearer-key auth --------------------------------------------
    let key = match authenticate(&state, &headers).await {
        Ok(k) => k,
        Err(resp) => return resp,
    };

    // --- 2. per-key rate limit ---------------------------------------------
    if !state.rate.allow(&key.id) {
        state.audit.emit(AuditEvent::warning(
            "relay.rate_limited",
            &key.id,
            "embeddings",
            "per-key token bucket empty",
        ));
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_exceeded",
            "Rate limit exceeded for this API key. Slow down and retry.",
        );
    }

    // --- 2b. per-key monthly budget ----------------------------------------
    if let Some(resp) = enforce_budget(&state, &key).await {
        return resp;
    }

    // --- 3. parse + validate the OpenAI request body -----------------------
    let req: EmbeddingRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                &format!("Malformed request body: {e}"),
            )
        }
    };
    if req.model.trim().is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "`model` is required.",
        );
    }
    let inputs = req.input.into_vec();
    if inputs.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "`input` must contain at least one string.",
        );
    }

    // --- 4. serve: forward upstream, or synthesize the offline stub --------
    let embeddings = match &state.config.upstream {
        Some(upstream) => {
            match gateway::forward_upstream_embeddings(&state.http, upstream, &req.model, &inputs)
                .await
            {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(error = %e, "upstream embeddings forward failed");
                    state.audit.emit(AuditEvent::warning(
                        "relay.upstream_error",
                        &key.id,
                        &req.model,
                        "upstream embeddings forward failed",
                    ));
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream_error",
                        "The configured upstream model gateway is unavailable.",
                    );
                }
            }
        }
        None => gateway::stub_embeddings(&req.model, &inputs),
    };

    let prompt_hash = gateway::embedding_hash(&req.model, &inputs);
    log_and_audit(&state, &key, &req.model, &prompt_hash, embeddings.prompt_tokens, 0, false).await;
    json_body(embeddings.body)
}

/// `GET /v1/models` — list the models this gateway serves (public path; requires a valid key).
pub async fn list_models(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = authenticate(&state, &headers).await {
        return resp;
    }
    let created = now_secs();
    let names: Vec<String> = match &state.config.upstream {
        Some(u) if !u.advertised_models().is_empty() => u.advertised_models(),
        // Stub mode (or an upstream with no rewrite map): advertise the synthetic chat + embeddings
        // stub models.
        _ => vec![
            gateway::stub_model().to_string(),
            gateway::embedding_stub_model().to_string(),
        ],
    };
    let data: Vec<serde_json::Value> = names
        .iter()
        .map(|id| {
            json!({
                "id": id,
                "object": "model",
                "created": created,
                "owned_by": "relay"
            })
        })
        .collect();
    Json(json!({ "object": "list", "data": data })).into_response()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Verify the `Authorization: Bearer <key>` header against an active stored key. On success returns
/// the [`ApiKey`]; on any failure returns a ready `401` OpenAI-style error response.
async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<ApiKey, Response> {
    let token = crate::auth::parse_bearer(headers).ok_or_else(|| {
        unauthorized("Missing bearer API key. Pass `Authorization: Bearer <relay key>`.")
    })?;
    let hash = crate::auth::hash_token(&token);
    match state.store.find_api_key_by_hash(&hash).await {
        Ok(Some(key)) if key.is_active() => Ok(key),
        Ok(Some(_)) => Err(unauthorized("This API key has been revoked.")),
        Ok(None) => Err(unauthorized("Invalid API key.")),
        Err(e) => {
            tracing::error!(error = %e, "api key lookup failed");
            Err(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Key verification failed.",
            ))
        }
    }
}

/// Enforce the key's monthly budget. Returns `Some(429 budget_exceeded)` when a configured
/// token OR USD cap is already reached for the current calendar month; `None` (allow) when the
/// key has no budget, is under budget, or the usage rollup fails (fail-open). Emits a `warning`
/// audit event on refusal.
async fn enforce_budget(state: &AppState, key: &ApiKey) -> Option<Response> {
    if !key.has_budget() {
        return None;
    }
    let since = crate::month_start_secs(now_secs());
    let usage = match state.store.usage_since(&key.id, since).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e, "budget usage rollup failed — allowing request");
            return None;
        }
    };
    let over_tokens = key.budget_tokens > 0 && usage.tokens >= key.budget_tokens;
    let over_cost = key.budget_usd > 0.0 && usage.cost_usd >= key.budget_usd;
    if over_tokens || over_cost {
        state.audit.emit(AuditEvent::warning(
            "relay.budget_exceeded",
            &key.id,
            "chat.completions",
            "monthly per-key budget reached",
        ));
        return Some(error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "budget_exceeded",
            "Monthly budget exceeded for this API key. Raise the budget or wait for the next month.",
        ));
    }
    None
}

/// Record the request-log row and emit the non-blocking audit event. Never carries prompt text.
async fn log_and_audit(
    state: &AppState,
    key: &ApiKey,
    model: &str,
    prompt_hash: &str,
    prompt_tokens: i64,
    completion_tokens: i64,
    cached: bool,
) {
    let cost_usd = state
        .config
        .price_map
        .cost(model, prompt_tokens, completion_tokens);
    let entry = RequestLog {
        id: format!("rq_{}", random_alnum(20)),
        api_key_id: key.id.clone(),
        model: model.to_string(),
        prompt_hash: prompt_hash.to_string(),
        prompt_tokens,
        completion_tokens,
        cost_usd,
        cached,
        created_at: now_secs(),
    };
    if let Err(e) = state.store.insert_request_log(&entry).await {
        tracing::warn!(error = %e, "request log insert failed (response still served)");
    }
    state.audit.emit(AuditEvent::info(
        "relay.request",
        &key.id,
        model,
        &format!("cached={cached} prompt_tokens={prompt_tokens} completion_tokens={completion_tokens}"),
    ));
}

/// A `401` with the `WWW-Authenticate: Bearer` challenge + OpenAI error envelope.
fn unauthorized(message: &str) -> Response {
    let mut resp = error_response(StatusCode::UNAUTHORIZED, "invalid_request_error", message);
    resp.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

/// Build an OpenAI-shaped `{ "error": { message, type } }` JSON response at `status`.
fn error_response(status: StatusCode, type_: &str, message: &str) -> Response {
    let mut resp = (
        status,
        Json(json!({ "error": { "message": message, "type": type_ } })),
    )
        .into_response();
    if status == StatusCode::TOO_MANY_REQUESTS {
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    resp
}

/// TTL-aware cache read. Returns the stored [`CacheEntry`] only when it is still fresh under
/// `RELAY_CACHE_TTL_SECS`; a stale row is EVICTED (so the caller's miss path re-inserts a fresh
/// answer, since `put_cache` is first-writer-wins) and treated as a miss. A store error also
/// degrades to a miss — the request is still served.
async fn fresh_cache(state: &AppState, prompt_hash: &str) -> Option<CacheEntry> {
    match state.store.get_cache(prompt_hash).await {
        Ok(Some(hit)) if state.config.cache_is_fresh(hit.created_at, now_secs()) => Some(hit),
        Ok(Some(_)) => {
            if let Err(e) = state.store.delete_cache(prompt_hash).await {
                tracing::warn!(error = %e, "stale cache eviction failed");
            }
            None
        }
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(error = %e, "cache lookup failed — treating as miss");
            None
        }
    }
}

/// Return a pre-serialized `chat.completion` JSON string with the right content type.
fn json_body(body: String) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

/// Serve a `stream:true` request as an UNBUFFERED Server-Sent-Events pass-through.
///
/// Auth, rate limit, and the BUDGET PRECHECK already ran in the shared pipeline above — an
/// exhausted budget was refused `429` before any upstream contact. Streamed responses BYPASS the
/// response cache in BOTH directions, deliberately:
///
/// - no cache READ: a cached row is one buffered `chat.completion` JSON; replaying it as
///   synthetic SSE would fabricate chunk ids/timing no model produced, silently changing what a
///   streaming caller observes versus a real pass-through;
/// - no cache WRITE: caching would require buffering the entire stream in memory before the row
///   exists — defeating the point of an unbuffered pass-through — and a partial/aborted stream
///   must never poison the cache the non-streaming path serves verbatim.
///
/// Usage is still accounted exactly like the non-streaming path: the pass-through bytes are teed
/// (see [`stream_with_accounting`]) and the final `usage` chunk — requested via the injected
/// `stream_options.include_usage` — is parsed once the stream ends; when the upstream never emits
/// usage the counts are estimated from the accumulated content and MARKED `usage=estimated` in
/// the audit trail. With no upstream configured the deterministic stub completion is synthesized
/// into a small SSE stream and fed through the SAME tee. A pre-stream upstream failure degrades
/// to a `502` JSON envelope — never a `500`.
async fn stream_completion(
    state: &AppState,
    key: &ApiKey,
    req: &ChatRequest,
    prompt_hash: &str,
) -> Response {
    let prompt_estimate = gateway::prompt_token_estimate(&req.messages);
    match &state.config.upstream {
        Some(upstream) => match gateway::forward_upstream_stream(&state.http, upstream, req).await {
            Ok(resp) => {
                let upstream_bytes = resp
                    .bytes_stream()
                    .map(|r| r.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e)));
                stream_with_accounting(state, key, &req.model, prompt_hash, prompt_estimate, upstream_bytes)
            }
            Err(e) => {
                tracing::warn!(error = %e, "upstream stream forward failed");
                state.audit.emit(AuditEvent::warning(
                    "relay.upstream_error",
                    &key.id,
                    &req.model,
                    "upstream stream forward failed",
                ));
                error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    "The configured upstream model gateway is unavailable.",
                )
            }
        },
        None => {
            // Offline dev: synthesize the SSE stream from the deterministic stub completion,
            // chunked per SSE event and fed through the SAME accounting tee as a real upstream,
            // so tests exercise the streaming + usage-parsing path with no network.
            let completion = gateway::stub_completion(&req.model, &req.messages);
            let (content, _, _) = gateway::extract_content_and_usage(&completion.body);
            let sse = gateway::content_to_sse(
                &req.model,
                &content,
                completion.prompt_tokens,
                completion.completion_tokens,
            );
            let events: Vec<Result<Bytes, std::io::Error>> = sse
                .split_inclusive("\n\n")
                .map(|event| Ok(Bytes::copy_from_slice(event.as_bytes())))
                .collect();
            stream_with_accounting(
                state,
                key,
                &req.model,
                prompt_hash,
                prompt_estimate,
                futures_util::stream::iter(events),
            )
        }
    }
}

/// Tee `stream` to the client UNBUFFERED while accumulating a copy for usage accounting.
///
/// Each chunk is forwarded to the response body the moment it arrives (a bounded channel — a slow
/// client back-pressures the upstream pull instead of buffering). When the stream ends — normally,
/// on an upstream mid-stream error, or because the client disconnected — the accumulated SSE text
/// is parsed for the final `usage` chunk and the request is recorded via [`record_stream_usage`],
/// so a streamed request never escapes the request log / budget rollup.
fn stream_with_accounting<S>(
    state: &AppState,
    key: &ApiKey,
    model: &str,
    prompt_hash: &str,
    prompt_estimate: i64,
    stream: S,
) -> Response
where
    S: futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let state = state.clone();
    let key = key.clone();
    let model = model.to_string();
    let prompt_hash = prompt_hash.to_string();
    tokio::spawn(async move {
        let mut stream = Box::pin(stream);
        let mut seen = String::new();
        while let Some(item) = stream.next().await {
            match item {
                Ok(bytes) => {
                    seen.push_str(&String::from_utf8_lossy(&bytes));
                    if tx.send(Ok(bytes)).await.is_err() {
                        // Client went away mid-stream: stop pulling from the upstream and
                        // account for what was actually delivered.
                        break;
                    }
                }
                Err(e) => {
                    // Mid-stream upstream failure: the 200 status line is already committed, so
                    // the best we can do is end the body; what streamed before the failure is
                    // still accounted below.
                    let _ = tx.send(Err(e)).await;
                    break;
                }
            }
        }
        drop(tx);
        let usage = gateway::usage_from_sse(&seen, prompt_estimate);
        record_stream_usage(&state, &key, &model, &prompt_hash, usage).await;
    });
    let body = Body::from_stream(futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }));
    (StatusCode::OK, sse_headers(), body).into_response()
}

/// Record a STREAMED request exactly like [`log_and_audit`] records a buffered one — the same
/// request-log row shape and the same price table — plus a `usage=` mark in the audit detail
/// saying whether the counts came from an explicit usage chunk (`reported`) or from the
/// content-length fallback (`estimated`). Streamed responses are never cache hits (`cached=false`).
async fn record_stream_usage(
    state: &AppState,
    key: &ApiKey,
    model: &str,
    prompt_hash: &str,
    usage: gateway::StreamUsage,
) {
    let cost_usd = state
        .config
        .price_map
        .cost(model, usage.prompt_tokens, usage.completion_tokens);
    let entry = RequestLog {
        id: format!("rq_{}", random_alnum(20)),
        api_key_id: key.id.clone(),
        model: model.to_string(),
        prompt_hash: prompt_hash.to_string(),
        prompt_tokens: usage.prompt_tokens,
        completion_tokens: usage.completion_tokens,
        cost_usd,
        cached: false,
        created_at: now_secs(),
    };
    if let Err(e) = state.store.insert_request_log(&entry).await {
        tracing::warn!(error = %e, "request log insert failed (stream already served)");
    }
    let mark = if usage.estimated { "estimated" } else { "reported" };
    state.audit.emit(AuditEvent::info(
        "relay.request",
        &key.id,
        model,
        &format!(
            "cached=false streamed=true usage={mark} prompt_tokens={} completion_tokens={}",
            usage.prompt_tokens, usage.completion_tokens
        ),
    ));
}

/// SSE response headers (the `chat.completion.chunk` content type + no-cache) shared by the stub
/// stream and the upstream passthrough.
fn sse_headers() -> [(header::HeaderName, &'static str); 2] {
    [
        (header::CONTENT_TYPE, "text/event-stream"),
        (header::CACHE_CONTROL, "no-cache"),
    ]
}
