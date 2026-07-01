//! The OpenAI-compatible gateway (`/v1/...`) — Relay's OWN bearer-key auth surface.
//!
//! This subtree is `auth=public` at the Sluice gateway (an SDK/`curl` client cannot speak the
//! browser OIDC/cookie SSO), so Relay authenticates every `/v1` call itself against a minted API
//! key (`Authorization: Bearer <relay key>`, verified by SHA-256 against `api_keys.key_hash`).
//! Missing/invalid/revoked keys get a `401` OpenAI-style error envelope.
//!
//! `POST /v1/chat/completions` then: (1) per-key token-bucket rate limit (`429` on trip);
//! (2) response cache keyed by sha256(model+messages) — a hit returns the cached body and logs
//! `cached=true`; (3) a miss forwards to the configured upstream (or, with none, serves the
//! deterministic offline STUB). Every served request is logged (no prompt text) and emits a
//! non-blocking `relay.request` audit event.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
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
    // Only when the client asked for `stream:true`. The non-streaming path below is byte-for-byte
    // unchanged — auth, rate limit, parse, validate, cache, and audit are all shared above.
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

/// Serve a `stream:true` request as Server-Sent Events. Mirrors the non-streaming path's cache +
/// audit semantics: a cache HIT re-streams the stored completion token-by-token (`cached=true`);
/// on a MISS the stub answer is cached (so future stream/non-stream hits stay consistent) and then
/// streamed, while a configured upstream is forwarded with `stream:true` and its SSE is passed
/// through verbatim. Errors degrade to a `502` JSON envelope — never a `500`.
async fn stream_completion(
    state: &AppState,
    key: &ApiKey,
    req: &ChatRequest,
    prompt_hash: &str,
) -> Response {
    // --- cache lookup: re-stream the stored body token-by-token (TTL-aware) ------------
    if let Some(hit) = fresh_cache(state, prompt_hash).await {
        let (content, prompt_tokens, completion_tokens) =
            gateway::extract_content_and_usage(&hit.response_body);
        log_and_audit(state, key, &req.model, prompt_hash, prompt_tokens, completion_tokens, true)
            .await;
        return sse_body(gateway::content_to_sse(&req.model, &content));
    }

    // --- miss: forward upstream (SSE passthrough), or stream the stub ------
    match &state.config.upstream {
        Some(upstream) => match gateway::forward_upstream_stream(&state.http, upstream, req).await {
            Ok(resp) => {
                // Token usage is not parsed from the passthrough stream: log the prompt estimate
                // (completion unknown ⇒ 0). The non-streaming path still records exact upstream usage.
                let prompt_tokens = gateway::prompt_token_estimate(&req.messages);
                log_and_audit(state, key, &req.model, prompt_hash, prompt_tokens, 0, false).await;
                sse_passthrough(resp)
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
            let completion = gateway::stub_completion(&req.model, &req.messages);
            // Cache the full completion (first writer wins) so a later identical request — streaming
            // or not — is served from cache, exactly like the non-streaming path.
            if let Err(e) = state
                .store
                .put_cache(&CacheEntry {
                    prompt_hash: prompt_hash.to_string(),
                    model: req.model.clone(),
                    response_body: completion.body.clone(),
                    created_at: now_secs(),
                })
                .await
            {
                tracing::warn!(error = %e, "cache write failed (response still served)");
            }
            let (content, _, _) = gateway::extract_content_and_usage(&completion.body);
            log_and_audit(
                state,
                key,
                &req.model,
                prompt_hash,
                completion.prompt_tokens,
                completion.completion_tokens,
                false,
            )
            .await;
            sse_body(gateway::content_to_sse(&req.model, &content))
        }
    }
}

/// SSE response headers (the `chat.completion.chunk` content type + no-cache) shared by both the
/// stub/cache-hit streams and the upstream passthrough.
fn sse_headers() -> [(header::HeaderName, &'static str); 2] {
    [
        (header::CONTENT_TYPE, "text/event-stream"),
        (header::CACHE_CONTROL, "no-cache"),
    ]
}

/// A fully-rendered SSE body (stub / cache hit) returned in one response.
fn sse_body(body: String) -> Response {
    (StatusCode::OK, sse_headers(), body).into_response()
}

/// Stream an upstream response's SSE body straight through to the client.
fn sse_passthrough(resp: reqwest::Response) -> Response {
    let body = axum::body::Body::from_stream(resp.bytes_stream());
    (StatusCode::OK, sse_headers(), body).into_response()
}
