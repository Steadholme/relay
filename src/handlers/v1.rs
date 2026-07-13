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

use std::collections::HashSet;

use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use serde_json::json;

use crate::audit::AuditEvent;
use crate::convert::{self, ClaudeMessagesRequest};
use crate::gateway::{self, ChatRequest, Completion, EmbeddingRequest, GatewayError};
use crate::model::{ApiKey, CacheEntry, Channel, RequestLog, AUTO_BAN_THRESHOLD, CHANNEL_COOLDOWN_SECS};
use crate::routing;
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
    if let Some(resp) = enforce_limits(&state, &key).await {
        return resp;
    }

    // --- 3. parse the OpenAI request body ----------------------------------
    let mut req: ChatRequest = match serde_json::from_slice(&body) {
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

    // Cache key is computed from the REQUESTED model (suffix included) so distinct reasoning
    // efforts (`gpt-5-high` vs `gpt-5-low`) never share a cached answer; reasoning resolution then
    // rewrites `req.model` to the real model for routing / pricing / forwarding. A plain model is a
    // no-op (base == requested), so the whole path stays byte-identical.
    let prompt_hash = gateway::prompt_hash(&req.model, &req.messages, req.temperature, req.max_tokens);
    apply_reasoning(&mut req);
    // Resolve the client-facing model through the alias map (no-op when unconfigured) so routing,
    // pricing, and logging all use the real model. The cache key above stays keyed on the requested
    // name (distinct aliases never share a cached answer), mirroring the reasoning-suffix behavior.
    req.model = resolve_alias(&state, &req.model).await;

    // --- 3b. streaming branch (additive) -----------------------------------
    // Only when the client asked for `stream:true`. Auth, rate limit, and the BUDGET PRECHECK all
    // ran above — shared with (and ordered exactly like) the non-streaming path, so an exhausted
    // budget is refused 429 BEFORE any upstream contact. The non-streaming path below stays
    // byte-for-byte unchanged; the streaming path bypasses the cache (see stream_completion).
    if req.stream == Some(true) {
        return stream_completion(&state, &key, &req, &prompt_hash).await;
    }

    // --- 4/5. cache lookup + miss (forward via channel / env upstream / stub), logged + cached ---
    match serve_completion(&state, &key, &req, &prompt_hash).await {
        Ok((body, _, _, _)) => json_body(body),
        Err(resp) => resp,
    }
}

/// `POST /v1/messages` — the INBOUND Anthropic Messages API surface.
///
/// Accepts the Anthropic request shape (`{model, system, messages, max_tokens, temperature,
/// stream}`), converts it to the internal OpenAI-chat representation, runs it through the SAME
/// pipeline as `chat_completions` (auth, rate limit, budget, routing/channels, pricing, cache,
/// logging — via [`serve_completion`]), then converts the OpenAI-shaped answer BACK to the
/// Anthropic Messages response (content blocks + `stop_reason` + `usage {input_tokens,
/// output_tokens}`). `stream:true` re-frames the answer as the Anthropic SSE event stream
/// (`message_start` / `content_block_*` / `message_delta` / `message_stop`). Text-first: `tool_use`
/// / image blocks degrade to their text (a documented partial).
pub async fn messages(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    // Auth + rate limit + budget: identical, ordered gates to the OpenAI chat path.
    let key = match authenticate(&state, &headers).await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    if !state.rate.allow(&key.id) {
        state.audit.emit(AuditEvent::warning(
            "relay.rate_limited",
            &key.id,
            "messages",
            "per-key token bucket empty",
        ));
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_exceeded",
            "Rate limit exceeded for this API key. Slow down and retry.",
        );
    }
    if let Some(resp) = enforce_limits(&state, &key).await {
        return resp;
    }

    let creq: ClaudeMessagesRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                &format!("Malformed request body: {e}"),
            )
        }
    };
    if creq.model.trim().is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "invalid_request_error", "`model` is required.");
    }
    // The client-facing model (suffix included) is echoed back on the Anthropic response.
    let client_model = creq.model.clone();
    let stream = creq.stream == Some(true);
    let mut req = convert::claude_request_to_chat(&creq);
    if req.messages.is_empty() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "`messages` must contain at least one message.",
        );
    }

    let prompt_hash = gateway::prompt_hash(&req.model, &req.messages, req.temperature, req.max_tokens);
    apply_reasoning(&mut req);
    req.model = resolve_alias(&state, &req.model).await;

    let (openai_body, _, _, _) = match serve_completion(&state, &key, &req, &prompt_hash).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    if stream {
        // Re-frame the buffered answer as the Anthropic SSE event stream (already logged/billed by
        // serve_completion). Text-first — a single text content block.
        let v: serde_json::Value = serde_json::from_str(&openai_body).unwrap_or(serde_json::Value::Null);
        let content = v["choices"][0]["message"]["content"].as_str().unwrap_or_default();
        let finish = v["choices"][0]["finish_reason"].as_str().unwrap_or("stop");
        let input_tokens = v["usage"]["prompt_tokens"].as_i64().unwrap_or(0);
        let output_tokens = v["usage"]["completion_tokens"].as_i64().unwrap_or(0);
        let sse = convert::claude_sse_from_completion(&client_model, content, input_tokens, output_tokens, finish);
        return (StatusCode::OK, sse_headers(), sse).into_response();
    }

    json_body(convert::chat_completion_to_claude(&openai_body, &client_model))
}

/// Serve one NON-STREAMING completion through the full pipeline: TTL-aware cache lookup (a hit is
/// logged + returned), else a miss forwarded via the channel table, the env upstream, or the
/// offline stub — cached (first-writer-wins) and logged. Returns `(openai_body, prompt_tokens,
/// completion_tokens, cached)`. Shared verbatim by `POST /v1/chat/completions` and the inbound
/// Anthropic `POST /v1/messages` path, so both surfaces bill/cache/audit identically.
pub(crate) async fn serve_completion(
    state: &AppState,
    key: &ApiKey,
    req: &ChatRequest,
    prompt_hash: &str,
) -> Result<(String, i64, i64, bool), Response> {
    let started = std::time::Instant::now();

    // Resolve the Provider topology before consulting the response cache. A cached answer must not
    // turn a channel-store outage into a successful response: while Relay cannot determine whether
    // channel mode is active, serving either cache, env upstream, or stub would bypass the published
    // routing boundary. A successfully loaded EMPTY list still preserves the compatibility fallback.
    let channels = load_channels(state).await?;
    if let Some(hit) = fresh_cache(state, prompt_hash).await {
        let prompt_tokens = gateway::prompt_token_estimate(&req.messages);
        let ms = started.elapsed().as_millis() as i64;
        log_and_audit(state, key, &req.model, prompt_hash, prompt_tokens, 0, true, ms).await;
        return Ok((hit.response_body, prompt_tokens, 0, true));
    }

    // Channel mode is active as soon as ANY channels row exists; an empty table keeps the
    // original env-upstream/stub path byte-identical.
    let completion = if !channels.is_empty() {
        match channel_completion(state, key, req, &channels).await {
            Ok(c) => c,
            Err(resp) => {
                // Terminal channel-mode failure => record an `error` log row for the admin Logs view.
                let ms = started.elapsed().as_millis() as i64;
                log_error(state, key, &req.model, prompt_hash, ms).await;
                return Err(resp);
            }
        }
    } else {
        match &state.config.upstream {
            Some(upstream) => match gateway::forward_upstream(&state.http, upstream, req).await {
                Ok(c) => c,
                Err(e) => {
                    let (code, _) = e.safe_diagnostic();
                    tracing::warn!(code, "upstream forward failed");
                    state.audit.emit(AuditEvent::warning(
                        "relay.upstream_error",
                        &key.id,
                        &req.model,
                        "upstream forward failed",
                    ));
                    let ms = started.elapsed().as_millis() as i64;
                    log_error(state, key, &req.model, prompt_hash, ms).await;
                    return Err(error_response(
                        StatusCode::BAD_GATEWAY,
                        "upstream_error",
                        "The configured upstream model gateway is unavailable.",
                    ));
                }
            },
            None => gateway::stub_completion(&req.model, &req.messages),
        }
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
            prompt_hash: prompt_hash.to_string(),
            model: req.model.clone(),
            response_body: response_body.clone(),
            created_at: now_secs(),
        })
        .await
    {
        tracing::warn!(error = %e, "cache write failed (response still served)");
    }

    let ms = started.elapsed().as_millis() as i64;
    log_and_audit(state, key, &req.model, prompt_hash, prompt_tokens, completion_tokens, false, ms).await;
    Ok((response_body, prompt_tokens, completion_tokens, false))
}

/// Resolve the new-api reasoning-effort suffix on `req.model` in place. When a `-high`/`-medium`/
/// `-low` (or `-thinking`) suffix is present the model is rewritten to the real model and
/// `reasoning_effort` is stamped for the outbound payload; a plain model is left untouched, so the
/// whole path is byte-identical for every existing model.
fn apply_reasoning(req: &mut ChatRequest) {
    let r = convert::parse_reasoning(&req.model);
    if r.is_active() {
        req.model = r.base_model.clone();
        // A bare `-thinking` (no explicit level) maps to `medium`.
        req.reasoning_effort = Some(match r.effort {
            Some(e) => e.as_str().to_string(),
            None => "medium".to_string(),
        });
    }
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
    if let Some(resp) = enforce_limits(&state, &key).await {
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

    // Resolve the client-facing model through the alias map (no-op when unconfigured).
    let model = resolve_alias(&state, &req.model).await;

    // --- 4. serve: forward via a channel, the env upstream, or the offline stub ---
    let started = std::time::Instant::now();
    let prompt_hash = gateway::embedding_hash(&model, &inputs);
    let channels = match load_channels(&state).await {
        Ok(channels) => channels,
        Err(response) => return response,
    };
    let embeddings = if !channels.is_empty() {
        match channel_embeddings(&state, &key, &model, &inputs, &channels).await {
            Ok(e) => e,
            Err(resp) => {
                let ms = started.elapsed().as_millis() as i64;
                log_error(&state, &key, &model, &prompt_hash, ms).await;
                return resp;
            }
        }
    } else {
        match &state.config.upstream {
            Some(upstream) => {
                match gateway::forward_upstream_embeddings(&state.http, upstream, &model, &inputs)
                    .await
                {
                    Ok(e) => e,
                    Err(e) => {
                        let (code, _) = e.safe_diagnostic();
                        tracing::warn!(code, "upstream embeddings forward failed");
                        state.audit.emit(AuditEvent::warning(
                            "relay.upstream_error",
                            &key.id,
                            &model,
                            "upstream embeddings forward failed",
                        ));
                        let ms = started.elapsed().as_millis() as i64;
                        log_error(&state, &key, &model, &prompt_hash, ms).await;
                        return error_response(
                            StatusCode::BAD_GATEWAY,
                            "upstream_error",
                            "The configured upstream model gateway is unavailable.",
                        );
                    }
                }
            }
            None => gateway::stub_embeddings(&model, &inputs),
        }
    };

    let ms = started.elapsed().as_millis() as i64;
    log_and_audit(&state, &key, &model, &prompt_hash, embeddings.prompt_tokens, 0, false, ms).await;
    json_body(embeddings.body)
}

/// `GET /v1/models` — list the models this gateway serves (public path; requires a valid key).
/// With channel rows present, the list is the SORTED UNION of every enabled channel's models;
/// with none, the original env-upstream / stub advertisement is unchanged.
pub async fn list_models(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = authenticate(&state, &headers).await {
        return resp;
    }
    let created = now_secs();
    let channels = match load_channels(&state).await {
        Ok(channels) => channels,
        Err(response) => return response,
    };
    let names: Vec<String> = if !channels.is_empty() {
        enabled_model_union(&channels).into_iter().collect()
    } else {
        match &state.config.upstream {
            Some(u) if !u.advertised_models().is_empty() => u.advertised_models(),
            // Stub mode (or an upstream with no rewrite map): advertise the synthetic chat +
            // embeddings stub models.
            _ => vec![
                gateway::stub_model().to_string(),
                gateway::embedding_stub_model().to_string(),
            ],
        }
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

pub(crate) fn enabled_model_union(channels: &[Channel]) -> std::collections::BTreeSet<String> {
    let mut set = std::collections::BTreeSet::new();
    for channel in channels.iter().filter(|c| c.enabled) {
        for model in channel.model_list() {
            set.insert(model);
        }
    }
    set
}

/// `GET /v1/usage` — the CALLER key's own token + cost totals over a window (OpenAI-ish).
///
/// Requires the same bearer-key auth as the rest of `/v1`; the totals are scoped to the presenting
/// key only (a key can never see another key's usage). The window is `?window=24h|7d|30d`
/// (default `30d`); totals come from ONE GROUP BY aggregate over the request log.
pub async fn usage(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<UsageQuery>,
) -> Response {
    let key = match authenticate(&state, &headers).await {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let (label, secs) = window_secs(&q.window);
    let since = now_secs() - secs;
    let rollup = match state.store.usage_for_key_since(&key.id, since).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e, "usage rollup failed");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Usage rollup failed.",
            );
        }
    };
    Json(json!({
        "object": "usage",
        "window": label,
        "start": since,
        "requests": rollup.requests,
        "prompt_tokens": rollup.prompt_tokens,
        "completion_tokens": rollup.completion_tokens,
        "total_tokens": rollup.prompt_tokens + rollup.completion_tokens,
        "cost_micro_usd": rollup.cost_micro,
        "cost_usd": rollup.cost_micro as f64 / 1_000_000.0,
    }))
    .into_response()
}

/// The `?window=` query for [`usage`]. Blank / unknown values fall back to the default window.
#[derive(serde::Deserialize)]
pub struct UsageQuery {
    #[serde(default)]
    pub window: String,
}

/// Map a window token (`24h` | `7d` | `30d`) to its `(canonical label, seconds)`. An unknown or
/// blank token defaults to `30d`. Shared by the `/v1/usage` endpoint and the admin Usage panel.
pub fn window_secs(window: &str) -> (&'static str, i64) {
    match window.trim() {
        "24h" | "1d" => ("24h", crate::config::DAY_SECS),
        "7d" => ("7d", crate::config::DAY_SECS * 7),
        _ => ("30d", crate::config::DAY_SECS * 30),
    }
}

// ---------------------------------------------------------------------------
// Channel routing (new-api scheme: priority tiers + weighted random + retry)
// ---------------------------------------------------------------------------

/// The full channel table. Channel mode is active when ANY row comes back; only a successfully
/// loaded EMPTY list permits the original env-upstream/stub compatibility path. A store failure
/// leaves Relay unable to prove which routing boundary is active, so it fails closed with 503.
async fn load_channels(state: &AppState) -> Result<Vec<Channel>, Response> {
    match state.store.list_channels().await {
        Ok(channels) => Ok(channels),
        Err(e) => {
            tracing::error!(error = %e, "channel topology unavailable — refusing fallback");
            state.audit.emit(AuditEvent::warning(
                "relay.channel_store_unavailable",
                "gateway",
                "channels",
                "provider topology unavailable; request failed closed",
            ));
            Err(error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                "Provider routing is temporarily unavailable. Retry later.",
            ))
        }
    }
}

/// Serve a NON-STREAMING chat completion through the channel table: select (priority tier +
/// weighted random), apply the channel's model_mapping, forward, and on a retryable failure
/// (5xx / timeout / connect error) exclude the channel and reselect, up to
/// [`routing::MAX_ATTEMPTS`] attempts. Failures increment the channel's consecutive-failure
/// counter (tripping the auto-ban); a success resets it.
async fn channel_completion(
    state: &AppState,
    key: &ApiKey,
    req: &ChatRequest,
    channels: &[Channel],
) -> Result<Completion, Response> {
    let mut excluded: HashSet<String> = HashSet::new();
    let now = now_secs();
    for _ in 0..routing::MAX_ATTEMPTS {
        let Some(channel) = routing::select_channel(
            channels,
            &req.model,
            &key.group,
            &excluded,
            now,
            &mut rand::thread_rng(),
        ) else {
            break;
        };
        match gateway::forward_channel(channel, req).await {
            Ok(c) => {
                channel_success(state, channel).await;
                return Ok(c);
            }
            Err(e) => {
                channel_failure(state, key, channel, &e).await;
                if !e.is_retryable() {
                    return Err(upstream_unavailable(state, key, &req.model));
                }
                excluded.insert(channel.id.clone());
            }
        }
    }
    Err(channels_exhausted(state, key, &req.model, &excluded))
}

/// Serve an embeddings request through the channel table — the same selection/retry pipeline as
/// [`channel_completion`], forwarding to the channel's derived `/v1/embeddings` endpoint.
async fn channel_embeddings(
    state: &AppState,
    key: &ApiKey,
    model: &str,
    inputs: &[String],
    channels: &[Channel],
) -> Result<gateway::Embeddings, Response> {
    let mut excluded: HashSet<String> = HashSet::new();
    let now = now_secs();
    for _ in 0..routing::MAX_ATTEMPTS {
        let Some(channel) = routing::select_channel(
            channels,
            model,
            &key.group,
            &excluded,
            now,
            &mut rand::thread_rng(),
        ) else {
            break;
        };
        // Embeddings always use the OpenAI wire shape (Claude/Gemini embeddings differ); the
        // channel `format` governs only the chat path.
        match gateway::forward_channel_embeddings(channel, model, inputs).await {
            Ok(e) => {
                channel_success(state, channel).await;
                return Ok(e);
            }
            Err(e) => {
                channel_failure(state, key, channel, &e).await;
                if !e.is_retryable() {
                    return Err(upstream_unavailable(state, key, model));
                }
                excluded.insert(channel.id.clone());
            }
        }
    }
    Err(channels_exhausted(state, key, model, &excluded))
}

/// Reset a channel's failure counter after a served request (best-effort; a store error only logs).
async fn channel_success(state: &AppState, channel: &Channel) {
    if let Err(e) = state.store.record_channel_success(&channel.id).await {
        tracing::warn!(error = %e, channel = %channel.id, "channel success record failed");
    }
}

/// Record one channel failure: bump `consecutive_failures` + stamp `last_error`, and when the
/// channel opted into `auto_ban` and the counter reaches [`AUTO_BAN_THRESHOLD`], DISABLE it and
/// emit the audit event — the new-api auto-ban, natively.
async fn channel_failure(state: &AppState, key: &ApiKey, channel: &Channel, err: &GatewayError) {
    if err.is_throttle() {
        let until = now_secs() + CHANNEL_COOLDOWN_SECS;
        if let Err(e) = state.store.set_channel_cooldown(&channel.id, until).await {
            tracing::warn!(error = %e, channel = %channel.id, "channel cooldown stamp failed");
        }
        state.audit.emit(AuditEvent::notice(
            "relay.channel_cooldown",
            &key.id,
            &channel.id,
            &format!("channel cooling {CHANNEL_COOLDOWN_SECS}s after upstream throttle"),
        ));
        return;
    }
    let (code, _) = err.safe_diagnostic();
    tracing::warn!(code, channel = %channel.id, "channel upstream failure");
    let count = match state
        .store
        .record_channel_failure(&channel.id, &err.safe_record())
        .await
    {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(error = %e, channel = %channel.id, "channel failure record failed");
            return;
        }
    };
    if channel.auto_ban && count >= AUTO_BAN_THRESHOLD {
        match state.store.set_channel_enabled(&channel.id, false).await {
            Ok(_) => {
                tracing::warn!(channel = %channel.id, failures = count, "channel auto-banned");
                state.audit.emit(AuditEvent::warning(
                    "relay.channel_autoban",
                    &key.id,
                    &channel.id,
                    &format!("channel auto-disabled after {count} consecutive upstream failures"),
                ));
            }
            Err(e) => tracing::warn!(error = %e, channel = %channel.id, "channel auto-ban failed"),
        }
    }
}

/// The terminal channel-mode failure: no candidate ever existed => `503 no_available_channel`
/// (no enabled channel serves the model); otherwise every attempted channel failed => the same
/// `502 upstream_error` envelope the env path returns.
fn channels_exhausted(
    state: &AppState,
    key: &ApiKey,
    model: &str,
    excluded: &HashSet<String>,
) -> Response {
    if excluded.is_empty() {
        state.audit.emit(AuditEvent::warning(
            "relay.no_channel",
            &key.id,
            model,
            "no enabled channel serves the requested model",
        ));
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "no_available_channel",
            &format!("No enabled channel serves model `{model}`."),
        );
    }
    upstream_unavailable(state, key, model)
}

/// The shared `502 upstream_error` envelope + audit event (identical to the env-upstream path).
fn upstream_unavailable(state: &AppState, key: &ApiKey, model: &str) -> Response {
    state.audit.emit(AuditEvent::warning(
        "relay.upstream_error",
        &key.id,
        model,
        "upstream forward failed",
    ));
    error_response(
        StatusCode::BAD_GATEWAY,
        "upstream_error",
        "The configured upstream model gateway is unavailable.",
    )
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
        Ok(Some(key)) if key.is_usable(now_secs()) => Ok(key),
        Ok(Some(key)) if !key.is_active() => Err(unauthorized("This API key has been revoked.")),
        // Active but past its (optional) expiry.
        Ok(Some(_)) => Err(unauthorized("This API key has expired.")),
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

/// Enforce a caller's spend limits BEFORE serving, layered in order:
///
/// 1. per-token QUOTA — refuse `429 insufficient_quota` when the token's own remaining quota is
///    exhausted (`token_quota == 0`; `-1` = unlimited, the default, never trips);
/// 2. user CREDITS vs per-key BUDGET — when the key's OWNER has a `user_credits` row, refuse
///    `429 insufficient_credit` once the balance is `<= 0`; otherwise fall back to the EXISTING
///    monthly per-key budget behavior, BYTE-IDENTICAL. The two are mutually exclusive at the owner
///    level, so an admin-issued key with a budget and NO credit row is completely unaffected.
///
/// Returns `Some(429)` to refuse, `None` to allow. Fails OPEN on a store error (never blocks on an
/// infra hiccup — the same posture as the cache/budget path).
pub(crate) async fn enforce_limits(state: &AppState, key: &ApiKey) -> Option<Response> {
    if key.token_quota_exhausted() {
        state.audit.emit(AuditEvent::warning(
            "relay.quota_exceeded",
            &key.id,
            "chat.completions",
            "per-token quota exhausted",
        ));
        return Some(error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "insufficient_quota",
            "This API key's quota is exhausted. Ask an admin to raise it.",
        ));
    }
    match state.store.find_user_credit(&key.owner_sub).await {
        Ok(Some(credit)) => {
            if credit.balance_micro <= 0 {
                state.audit.emit(AuditEvent::warning(
                    "relay.credit_exhausted",
                    &key.id,
                    "chat.completions",
                    "user credit balance exhausted",
                ));
                return Some(error_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "insufficient_credit",
                    "Your credit balance is exhausted. Redeem a code or ask an admin to top up.",
                ));
            }
            None
        }
        // No credit row => the existing per-key monthly budget behavior, unchanged.
        Ok(None) => enforce_budget(state, key).await,
        Err(e) => {
            tracing::warn!(error = %e, "credit lookup failed — falling back to budget check");
            enforce_budget(state, key).await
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

/// Compute the `(cost_usd, cost_micro)` of one request, INCLUDING the optional per-group multiplier.
///
/// The base cost is: an ENABLED [`model_prices`](crate::store::Store::find_model_price) row's integer
/// micro-USD per-1k math (`ModelPrice::cost_micro`), else the EXISTING flat/env
/// [`PriceMap`](crate::config::PriceMap) cost. The key/user `group`'s multiplier (thousandths;
/// `1000` = 1.0x) is then applied. When the group is empty OR has no ratio row (the default) the
/// multiplier is the identity and the result is BYTE-IDENTICAL to the pre-ratio behavior — the empty
/// group takes a fast path with NO extra query. A store lookup error fails OPEN (never blocks the
/// served request), mirroring the cache/budget posture.
async fn compute_cost(
    state: &AppState,
    model: &str,
    group: &str,
    prompt_tokens: i64,
    completion_tokens: i64,
) -> (f64, i64) {
    let (usd, micro) = base_cost(state, model, prompt_tokens, completion_tokens).await;
    let mult = group_multiplier(state, group).await;
    if mult == crate::model::GroupRatio::IDENTITY_MILLI {
        (usd, micro) // no multiplier => byte-identical to before
    } else {
        let m = crate::model::GroupRatio::apply(mult, micro);
        (m as f64 / 1_000_000.0, m)
    }
}

/// The base `(cost_usd, cost_micro)` (priced row else flat/env), before any group multiplier.
async fn base_cost(
    state: &AppState,
    model: &str,
    prompt_tokens: i64,
    completion_tokens: i64,
) -> (f64, i64) {
    match state.store.find_model_price(model).await {
        Ok(Some(price)) if price.enabled => {
            let micro = price.cost_micro(prompt_tokens, completion_tokens);
            (micro as f64 / 1_000_000.0, micro)
        }
        Ok(_) => flat_cost(state, model, prompt_tokens, completion_tokens),
        Err(e) => {
            tracing::warn!(error = %e, "model price lookup failed — using flat/env cost");
            flat_cost(state, model, prompt_tokens, completion_tokens)
        }
    }
}

/// The optional per-group cost multiplier in thousandths. An empty group takes the identity fast
/// path (no query); an unmatched group or a store error also degrades to the identity (1.0x).
async fn group_multiplier(state: &AppState, group: &str) -> i64 {
    if group.is_empty() {
        return crate::model::GroupRatio::IDENTITY_MILLI;
    }
    match state.store.find_group_ratio(group).await {
        Ok(Some(m)) => m,
        Ok(None) => crate::model::GroupRatio::IDENTITY_MILLI,
        Err(e) => {
            tracing::warn!(error = %e, "group ratio lookup failed — using 1.0x");
            crate::model::GroupRatio::IDENTITY_MILLI
        }
    }
}

/// The existing flat/env cost (USD) plus its micro-USD rounding — the backward-compatible fallback.
fn flat_cost(state: &AppState, model: &str, prompt_tokens: i64, completion_tokens: i64) -> (f64, i64) {
    let usd = state
        .config
        .price_map
        .cost(model, prompt_tokens, completion_tokens);
    (usd, (usd * 1_000_000.0).round() as i64)
}

/// Resolve a client-facing model name through the ALIAS map: returns the alias TARGET when a row
/// exists (and is non-blank), else the input unchanged. An empty alias table is a no-op; a store
/// error fails OPEN to the input (mirrors the cost/cache posture).
async fn resolve_alias(state: &AppState, model: &str) -> String {
    match state.store.find_model_alias(model).await {
        Ok(Some(target)) if !target.trim().is_empty() => target,
        Ok(_) => model.to_string(),
        Err(e) => {
            tracing::warn!(error = %e, "model alias lookup failed — using requested model");
            model.to_string()
        }
    }
}

/// Record the request-log row (status `ok`), decrement the caller's credit/quota, and emit the
/// non-blocking audit event. Never carries prompt text.
#[allow(clippy::too_many_arguments)] // Ledger fields stay explicit at every accounting call site.
async fn log_and_audit(
    state: &AppState,
    key: &ApiKey,
    model: &str,
    prompt_hash: &str,
    prompt_tokens: i64,
    completion_tokens: i64,
    cached: bool,
    latency_ms: i64,
) {
    let (cost_usd, cost_micro) =
        compute_cost(state, model, &key.group, prompt_tokens, completion_tokens).await;
    let entry = RequestLog {
        id: format!("rq_{}", random_alnum(20)),
        api_key_id: key.id.clone(),
        model: model.to_string(),
        prompt_hash: prompt_hash.to_string(),
        prompt_tokens,
        completion_tokens,
        cost_usd,
        cost_micro,
        cached,
        status: "ok".to_string(),
        latency_ms: latency_ms.max(0),
        created_at: now_secs(),
    };
    if let Err(e) = state.store.insert_request_log(&entry).await {
        tracing::warn!(error = %e, "request log insert failed (response still served)");
    }
    meter_spend(state, key, cost_micro).await;
    state.audit.emit(AuditEvent::info(
        "relay.request",
        &key.id,
        model,
        &format!("cached={cached} prompt_tokens={prompt_tokens} completion_tokens={completion_tokens}"),
    ));
}

/// Decrement the caller's CREDIT balance and the token's per-token QUOTA by `cost_micro` — the
/// post-serve metering. Both are no-ops when there is no credit row / the quota is unlimited (`-1`),
/// so a caller on the pure per-key-budget path is untouched. Best-effort: a store error only logs
/// (the request was already served). Skips entirely for a zero cost (an unpriced request).
async fn meter_spend(state: &AppState, key: &ApiKey, cost_micro: i64) {
    if cost_micro <= 0 {
        return;
    }
    if let Err(e) = state.store.deduct_user_credit(&key.owner_sub, cost_micro, now_secs()).await {
        tracing::warn!(error = %e, "credit decrement failed (response already served)");
    }
    if key.has_token_quota() {
        if let Err(e) = state.store.decrement_token_quota(&key.id, cost_micro).await {
            tracing::warn!(error = %e, "token quota decrement failed (response already served)");
        }
    }
}

/// Record a FAILED (`status=error`) request-log row so the admin Logs status filter has error rows
/// to match. Zero tokens/cost; never meters spend. Best-effort — a store error only logs.
async fn log_error(state: &AppState, key: &ApiKey, model: &str, prompt_hash: &str, latency_ms: i64) {
    let entry = RequestLog {
        id: format!("rq_{}", random_alnum(20)),
        api_key_id: key.id.clone(),
        model: model.to_string(),
        prompt_hash: prompt_hash.to_string(),
        prompt_tokens: 0,
        completion_tokens: 0,
        cost_usd: 0.0,
        cost_micro: 0,
        cached: false,
        status: "error".to_string(),
        latency_ms: latency_ms.max(0),
        created_at: now_secs(),
    };
    if let Err(e) = state.store.insert_request_log(&entry).await {
        tracing::warn!(error = %e, "error request-log insert failed");
    }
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
pub(crate) async fn stream_completion(
    state: &AppState,
    key: &ApiKey,
    req: &ChatRequest,
    prompt_hash: &str,
) -> Response {
    let prompt_estimate = gateway::prompt_token_estimate(&req.messages);

    // Channel mode: the stream picks a channel EXACTLY like the buffered path (priority tier +
    // weighted random + retry on a pre-stream failure), then passes the SSE bytes through the
    // same accounting tee. Once streaming begins the chosen channel is committed — a mid-stream
    // failure can only end the body (the 200 is already on the wire), exactly as before.
    let channels = match load_channels(state).await {
        Ok(channels) => channels,
        Err(response) => return response,
    };
    if !channels.is_empty() {
        let mut excluded: HashSet<String> = HashSet::new();
        let now = now_secs();
        for _ in 0..routing::MAX_ATTEMPTS {
            let Some(channel) = routing::select_channel(
                &channels,
                &req.model,
                &key.group,
                &excluded,
                now,
                &mut rand::thread_rng(),
            ) else {
                break;
            };
            // A non-OpenAI channel has no native OpenAI SSE to pass through: fetch it buffered via
            // the format translator, then synthesize an OpenAI SSE stream from the answer (fed
            // through the SAME accounting tee). An OpenAI channel keeps the true unbuffered
            // pass-through, byte-identical to before.
            if channel.channel_format() != crate::model::ChannelFormat::OpenAI {
                match gateway::forward_channel(channel, req).await {
                    Ok(completion) => {
                        channel_success(state, channel).await;
                        return synthesized_stream(state, key, &req.model, prompt_hash, prompt_estimate, completion);
                    }
                    Err(e) => {
                        channel_failure(state, key, channel, &e).await;
                        if !e.is_retryable() {
                            return upstream_unavailable(state, key, &req.model);
                        }
                        excluded.insert(channel.id.clone());
                        continue;
                    }
                }
            }
            match gateway::forward_channel_stream(channel, req).await {
                Ok(resp) => {
                    channel_success(state, channel).await;
                    let upstream_bytes =
                        resp.bytes_stream().map(|r| r.map_err(std::io::Error::other));
                    return stream_with_accounting(
                        state,
                        key,
                        &req.model,
                        prompt_hash,
                        prompt_estimate,
                        upstream_bytes,
                    );
                }
                Err(e) => {
                    channel_failure(state, key, channel, &e).await;
                    if !e.is_retryable() {
                        return upstream_unavailable(state, key, &req.model);
                    }
                    excluded.insert(channel.id.clone());
                }
            }
        }
        return channels_exhausted(state, key, &req.model, &excluded);
    }

    match &state.config.upstream {
        Some(upstream) => match gateway::forward_upstream_stream(&state.http, upstream, req).await {
            Ok(resp) => {
                let upstream_bytes = resp
                    .bytes_stream()
                    .map(|r| r.map_err(std::io::Error::other));
                stream_with_accounting(state, key, &req.model, prompt_hash, prompt_estimate, upstream_bytes)
            }
            Err(e) => {
                let (code, _) = e.safe_diagnostic();
                tracing::warn!(code, "upstream stream forward failed");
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

/// Turn an already-buffered OpenAI [`Completion`] (e.g. a Claude/Gemini channel answer fetched
/// non-streaming, since those upstreams have no OpenAI SSE to pass through) into a synthesized
/// OpenAI SSE stream, fed through the SAME accounting tee as a real pass-through. Deterministic and
/// text-first — the streaming analogue of the buffered format-translation path.
fn synthesized_stream(
    state: &AppState,
    key: &ApiKey,
    model: &str,
    prompt_hash: &str,
    prompt_estimate: i64,
    completion: Completion,
) -> Response {
    let (content, _, _) = gateway::extract_content_and_usage(&completion.body);
    let sse = gateway::content_to_sse(
        model,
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
        model,
        prompt_hash,
        prompt_estimate,
        futures_util::stream::iter(events),
    )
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
    let (cost_usd, cost_micro) =
        compute_cost(state, model, &key.group, usage.prompt_tokens, usage.completion_tokens).await;
    let entry = RequestLog {
        id: format!("rq_{}", random_alnum(20)),
        api_key_id: key.id.clone(),
        model: model.to_string(),
        prompt_hash: prompt_hash.to_string(),
        prompt_tokens: usage.prompt_tokens,
        completion_tokens: usage.completion_tokens,
        cost_usd,
        cost_micro,
        cached: false,
        status: "ok".to_string(),
        latency_ms: 0,
        created_at: now_secs(),
    };
    if let Err(e) = state.store.insert_request_log(&entry).await {
        tracing::warn!(error = %e, "request log insert failed (stream already served)");
    }
    meter_spend(state, key, cost_micro).await;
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
