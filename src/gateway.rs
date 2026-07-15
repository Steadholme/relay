//! The OpenAI-compatible chat-completion engine: request/response shapes, the deterministic
//! cache key, token estimation, the offline extractive STUB, and upstream forwarding.
//!
//! This module is transport-agnostic: it knows nothing about auth, rate-limiting, the store, or
//! audit (those live in the handler). It turns a parsed [`ChatRequest`] into a [`Completion`] —
//! either by forwarding to a configured upstream (reqwest + rustls) or, when none is configured,
//! by synthesizing a deterministic answer EXTRACTIVELY from the conversation so the estate
//! (Grimoire et al.) stays fully functional offline.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::config::{Upstream, EMBEDDING_STUB_MODEL, STUB_MODEL};
use crate::now_secs;
use crate::random_alnum;

/// Dimensionality of the deterministic offline stub embedding (the feature-hashing bucket count).
pub const EMBEDDING_DIM: usize = 256;

/// One chat message (`role` is `system` | `user` | `assistant`; `content` is plain text).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChatMessage {
    pub role: String,
    #[serde(default)]
    pub content: String,
}

/// An inbound `POST /v1/chat/completions` body. Only the fields Relay acts on are typed. When
/// `stream` is `true` the handler answers as Server-Sent Events (OpenAI `chat.completion.chunk`
/// deltas); otherwise it answers with a single non-streaming `chat.completion` JSON exactly as
/// before.
#[derive(Clone, Debug, Deserialize)]
pub struct ChatRequest {
    pub model: String,
    #[serde(default)]
    pub messages: Vec<ChatMessage>,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub max_tokens: Option<i64>,
    #[serde(default)]
    pub stream: Option<bool>,
    /// OpenAI `stream_options` (e.g. `{"include_usage":true}`), forwarded on the streaming path.
    /// When absent (or not an object) Relay injects `include_usage:true` itself so the upstream's
    /// final SSE chunk carries authoritative token usage for the accounting tee. Ignored on the
    /// non-streaming path (which stays byte-identical).
    #[serde(default)]
    pub stream_options: Option<serde_json::Value>,
    /// OpenAI reasoning-effort (`low` | `medium` | `high`), resolved from a `-high`/`-medium`/`-low`
    /// (or `-thinking`) model-name suffix — or supplied verbatim by the client. `None` (the default)
    /// injects nothing, so every unsuffixed request forwards a byte-identical payload.
    #[serde(default)]
    pub reasoning_effort: Option<String>,
}

/// The result of serving one request: the full `chat.completion` JSON to return (and cache), plus
/// the token counts for the request log.
#[derive(Clone, Debug)]
pub struct Completion {
    pub body: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
}

/// Upstream forwarding failure (surfaced by the handler as a `502`).
#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    /// Transport-level failure: connect error, timeout, or an unreadable/invalid response body.
    #[error("upstream request failed: {0}")]
    Upstream(String),
    /// The upstream answered with a non-2xx HTTP status (`detail` is a capped body excerpt).
    #[error("upstream returned {status}: {detail}")]
    Status { status: u16, detail: String },
}

impl GatewayError {
    /// A credential-safe operational diagnosis. Upstream response bodies and transport strings
    /// are intentionally excluded because a hostile Provider can echo request headers into them.
    pub fn safe_diagnostic(&self) -> (&'static str, String) {
        match self {
            GatewayError::Status { status: 401, .. } => (
                "auth_rejected",
                "The Provider rejected the credential (HTTP 401).".to_string(),
            ),
            GatewayError::Status { status: 403, .. } => (
                "permission_denied",
                "The credential is valid but lacks permission for this model (HTTP 403)."
                    .to_string(),
            ),
            GatewayError::Status { status: 404, .. } => (
                "endpoint_mismatch",
                "The derived inference endpoint or model was not found (HTTP 404).".to_string(),
            ),
            GatewayError::Status { status: 429, .. } => (
                "rate_limited",
                "The Provider is reachable but currently rate-limited (HTTP 429).".to_string(),
            ),
            GatewayError::Status { status, .. } if *status >= 500 => (
                "upstream_error",
                format!("The Provider returned a server error (HTTP {status})."),
            ),
            GatewayError::Status { status, .. } => (
                "request_rejected",
                format!("The Provider rejected the request (HTTP {status})."),
            ),
            GatewayError::Upstream(detail) => {
                let lower = detail.to_ascii_lowercase();
                if lower.contains("model catalog exceeds") {
                    (
                        "catalog_too_large",
                        "The Provider model catalog exceeded Relay's safe response limit."
                            .to_string(),
                    )
                } else if lower.contains("model catalog")
                    || lower.contains("invalid upstream json")
                {
                    (
                        "invalid_catalog",
                        "Relay could not parse a safe model catalog from this Provider."
                            .to_string(),
                    )
                } else if lower.contains("timed out") || lower.contains("timeout") {
                    (
                        "connection_timeout",
                        "The Provider did not answer before the connection timeout.".to_string(),
                    )
                } else if lower.contains("certificate") || lower.contains("tls") {
                    (
                        "tls_error",
                        "Relay could not establish a trusted TLS connection.".to_string(),
                    )
                } else if lower.contains("dns") || lower.contains("resolve") {
                    (
                        "dns_error",
                        "Relay could not resolve the Provider hostname.".to_string(),
                    )
                } else {
                    (
                        "connection_error",
                        "Relay could not connect to the Provider endpoint.".to_string(),
                    )
                }
            }
        }
    }

    /// Safe text for persistence and logs; never includes a Provider response body or secret.
    pub fn safe_record(&self) -> String {
        let (code, detail) = self.safe_diagnostic();
        format!("{code}: {detail}")
    }

    /// Whether this failure is a transient upstream throttle/timeout that should cool the channel
    /// briefly instead of counting toward a permanent auto-ban.
    pub fn is_throttle(&self) -> bool {
        matches!(self, GatewayError::Status { status, .. } if matches!(status, 429 | 408 | 529))
    }

    /// Whether a DIFFERENT channel may succeed where this one failed — the channel-retry gate:
    /// 5xx, timeout, and connect/transport errors are retryable; a 4xx is the request's own fault
    /// (or a misconfigured key) and retrying another channel with the same request won't help.
    pub fn is_retryable(&self) -> bool {
        match self {
            GatewayError::Upstream(_) => true,
            GatewayError::Status { status, .. } => *status >= 500 || self.is_throttle(),
        }
    }
}

/// Build an egress-restricted HTTP client for a published Provider. The hostname is resolved,
/// every answer is checked against the production policy, and the accepted addresses are pinned
/// into the client. Redirects are disabled so a verified public endpoint cannot bounce a live
/// request into an internal service.
pub async fn build_provider_client(base_url: &str) -> Result<reqwest::Client, String> {
    build_provider_client_with_timeouts(
        base_url,
        Duration::from_secs(60),
        Duration::from_secs(10),
    )
    .await
}

/// The same Provider egress boundary with the shorter onboarding/test timeout.
pub async fn build_provider_probe_client(base_url: &str) -> Result<reqwest::Client, String> {
    build_provider_client_with_timeouts(
        base_url,
        Duration::from_secs(15),
        Duration::from_secs(5),
    )
    .await
}

async fn build_provider_client_with_timeouts(
    base_url: &str,
    request_timeout: Duration,
    connect_timeout: Duration,
) -> Result<reqwest::Client, String> {
    let url = reqwest::Url::parse(base_url)
        .map_err(|_| "Provider base URL must be a valid HTTP(S) URL.".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("Provider base URL must use http or https.".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Provider credentials belong in the credential field, not the URL.".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("Provider base URL cannot contain a query string or fragment.".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "Provider URL must include a host.".to_string())?;
    let host_lower = host.to_ascii_lowercase();
    if host_lower == "metadata.google.internal"
        || host_lower == "metadata"
        || host_lower.ends_with(".localhost")
        || host_lower == "localhost"
    {
        return Err("This Provider target is reserved and cannot be reached.".to_string());
    }
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "Provider URL must use a known or explicit port.".to_string())?;
    let resolved = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| "Provider hostname resolution timed out.".to_string())?
    .map_err(|_| "Provider hostname could not be resolved.".to_string())?
    .collect::<Vec<_>>();
    if resolved.is_empty() {
        return Err("Provider hostname resolved to no addresses.".to_string());
    }
    let production = std::env::var("STEADHOLME_PROFILE")
        .map(|value| value.trim().eq_ignore_ascii_case("prod"))
        .unwrap_or(false);
    let allow_private = !production
        || matches!(
            std::env::var("RELAY_PROVIDER_ALLOW_PRIVATE")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes" | "on"
        );
    for address in &resolved {
        validate_provider_ip(address.ip(), production, allow_private)?;
    }
    let all_private = resolved
        .iter()
        .all(|address| is_private_address(address.ip()));
    if url.scheme() == "http" && !all_private {
        return Err("Public Provider endpoints must use HTTPS.".to_string());
    }

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(request_timeout)
        .connect_timeout(connect_timeout);
    if host.parse::<IpAddr>().is_err() {
        let pinned: Vec<SocketAddr> = resolved;
        builder = builder.resolve_to_addrs(host, &pinned);
    }
    builder
        .build()
        .map_err(|_| "Relay could not build the Provider HTTP client.".to_string())
}

pub(crate) fn validate_provider_ip(
    ip: IpAddr,
    production: bool,
    allow_private: bool,
) -> Result<(), String> {
    if let IpAddr::V6(address) = ip {
        if let Some(mapped) = address.to_ipv4_mapped() {
            return validate_provider_ip(IpAddr::V4(mapped), production, allow_private);
        }
    }
    let blocked = match ip {
        IpAddr::V4(address) => {
            address.is_unspecified()
                || address.is_multicast()
                || address.is_link_local()
                || address.is_broadcast()
                || (production && address.is_loopback())
                || address.octets() == [100, 100, 100, 200]
        }
        IpAddr::V6(address) => {
            address.is_unspecified()
                || address.is_multicast()
                || address.is_unicast_link_local()
                || (production && address.is_loopback())
        }
    };
    if blocked {
        return Err("This Provider target is not allowed by the egress policy.".to_string());
    }
    if is_private_address(ip) && !allow_private {
        return Err("Private Provider targets require RELAY_PROVIDER_ALLOW_PRIVATE=on.".to_string());
    }
    Ok(())
}

fn is_private_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => {
            let octets = address.octets();
            address.is_private()
                || address.is_loopback()
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 198 && matches!(octets[1], 18 | 19))
        }
        IpAddr::V6(address) => {
            address.is_unique_local()
                || address.is_loopback()
                || address.to_ipv4_mapped().is_some_and(|mapped| {
                    is_private_address(IpAddr::V4(mapped))
                })
        }
    }
}

const MAX_PROVIDER_MODEL_CATALOG_BYTES: usize = 1_048_576;
const MAX_PROVIDER_MODELS: usize = 500;
const MAX_PROVIDER_MODEL_ID_BYTES: usize = 200;

/// A bounded, normalized snapshot of one Provider's upstream model catalog. Discovery is
/// stateless: the caller decides whether any model should enter a browser draft or persisted
/// allowlist.
pub struct ProviderModelCatalog {
    pub endpoint: String,
    pub models: Vec<String>,
    /// False when the Provider advertises another page or the bounded first page reaches Relay's
    /// item limit. Callers must not treat absent models as deleted from a partial snapshot.
    pub complete: bool,
}

/// Discover a Provider's models through the same pinned, no-redirect egress boundary used by
/// preflight. Response bytes and model counts are bounded before parsing or returning to the UI.
pub async fn discover_provider_models(
    channel: &crate::model::Channel,
) -> Result<ProviderModelCatalog, GatewayError> {
    let client = build_provider_probe_client(&channel.base_url)
        .await
        .map_err(GatewayError::Upstream)?;
    discover_provider_models_with_client(&client, channel).await
}

pub async fn discover_provider_models_with_client(
    client: &reqwest::Client,
    channel: &crate::model::Channel,
) -> Result<ProviderModelCatalog, GatewayError> {
    let mut endpoint = channel.models_url();
    if channel.channel_format() == crate::model::ChannelFormat::Gemini {
        endpoint.push_str(&format!("?pageSize={MAX_PROVIDER_MODELS}"));
    }
    let mut request = client
        .get(&endpoint)
        .header(reqwest::header::ACCEPT, "application/json");
    if !channel.api_key.is_empty() {
        request = match channel.channel_format() {
            crate::model::ChannelFormat::OpenAI => request.bearer_auth(&channel.api_key),
            crate::model::ChannelFormat::Claude => request
                .header("x-api-key", &channel.api_key)
                .header("anthropic-version", "2023-06-01"),
            crate::model::ChannelFormat::Gemini => {
                request.header("x-goog-api-key", &channel.api_key)
            }
        };
    }
    let response = request
        .send()
        .await
        .map_err(|error| GatewayError::Upstream(error.to_string()))?;
    let status = response.status();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_PROVIDER_MODEL_CATALOG_BYTES as u64)
    {
        return Err(GatewayError::Upstream(
            "Provider model catalog exceeds the safe response limit.".to_string(),
        ));
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| GatewayError::Upstream(error.to_string()))?;
        if body.len().saturating_add(chunk.len()) > MAX_PROVIDER_MODEL_CATALOG_BYTES {
            return Err(GatewayError::Upstream(
                "Provider model catalog exceeds the safe response limit.".to_string(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        return Err(GatewayError::Status {
            status: status.as_u16(),
            detail: String::from_utf8_lossy(&body).chars().take(200).collect(),
        });
    }
    let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| {
        GatewayError::Upstream("Provider model catalog contained invalid JSON.".to_string())
    })?;
    let (models, complete) = parse_provider_model_catalog(channel.channel_format(), &value)?;
    Ok(ProviderModelCatalog {
        endpoint,
        models,
        complete,
    })
}

fn parse_provider_model_catalog(
    format: crate::model::ChannelFormat,
    value: &serde_json::Value,
) -> Result<(Vec<String>, bool), GatewayError> {
    let (entries, source_count) = match format {
        crate::model::ChannelFormat::OpenAI | crate::model::ChannelFormat::Claude => value
            .get("data")
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                (
                    items
                        .iter()
                        .filter_map(|item| item.get("id").and_then(serde_json::Value::as_str))
                        .collect::<Vec<_>>(),
                    items.len(),
                )
            }),
        crate::model::ChannelFormat::Gemini => value
            .get("models")
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                (
                    items
                        .iter()
                        .filter(|item| {
                            item.get("supportedGenerationMethods")
                                .and_then(serde_json::Value::as_array)
                                .is_none_or(|methods| {
                                    methods.iter().any(|method| {
                                        method
                                            .as_str()
                                            .is_some_and(|name| name == "generateContent")
                                    })
                                })
                        })
                        .filter_map(|item| item.get("name").and_then(serde_json::Value::as_str))
                        .collect::<Vec<_>>(),
                    items.len(),
                )
            }),
    }
    .ok_or_else(|| {
        GatewayError::Upstream("Provider model catalog has an unsupported shape.".to_string())
    })?;

    let mut normalized = BTreeSet::new();
    for raw in entries {
        let model = raw.trim().strip_prefix("models/").unwrap_or(raw.trim());
        if model.is_empty()
            || model.len() > MAX_PROVIDER_MODEL_ID_BYTES
            || model.chars().any(|character| {
                character.is_control() || character.is_whitespace()
            })
        {
            continue;
        }
        normalized.insert(model.to_string());
        if normalized.len() >= MAX_PROVIDER_MODELS {
            break;
        }
    }
    if normalized.is_empty() {
        return Err(GatewayError::Upstream(
            "Provider model catalog contained no valid model identifiers.".to_string(),
        ));
    }
    let has_continuation = value
        .get("has_more")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || ["nextPageToken", "next_page_token", "next"]
            .iter()
            .any(|field| {
                value
                    .get(*field)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|token| !token.trim().is_empty())
            });
    let complete = !has_continuation && source_count < MAX_PROVIDER_MODELS;
    Ok((normalized.into_iter().collect(), complete))
}

/// Deterministic cache key: lowercase-hex SHA-256 of the model, the sampling parameters
/// (`temperature`, `max_tokens`), and every message, separated by control bytes so distinct inputs
/// can never collide by concatenation. Folding the sampling parameters in means `temperature=0` and
/// `temperature=1.5` over the same messages get DISTINCT cache keys (they no longer share a cached
/// answer). An unset parameter hashes as the empty string, so a request that omits it keeps a
/// stable key.
pub fn prompt_hash(
    model: &str,
    messages: &[ChatMessage],
    temperature: Option<f64>,
    max_tokens: Option<i64>,
) -> String {
    let mut h = Sha256::new();
    h.update(model.as_bytes());
    h.update([0x1e]); // record separator
    h.update(fmt_opt_f64(temperature).as_bytes());
    h.update([0x1f]); // unit separator
    h.update(fmt_opt_i64(max_tokens).as_bytes());
    h.update([0x1e]);
    for m in messages {
        h.update(m.role.as_bytes());
        h.update([0x1f]); // unit separator
        h.update(m.content.as_bytes());
        h.update([0x1e]);
    }
    hex::encode(h.finalize())
}

/// Canonical, deterministic rendering of an optional sampling float for the cache key. `None` is
/// the empty string (distinct from any present value); a present value uses Rust's shortest
/// round-trip float formatting, so `0.0`→`"0"` and `1.5`→`"1.5"` never collide.
fn fmt_opt_f64(v: Option<f64>) -> String {
    v.map(|x| x.to_string()).unwrap_or_default()
}

/// Canonical rendering of an optional integer sampling parameter for the cache key.
fn fmt_opt_i64(v: Option<i64>) -> String {
    v.map(|x| x.to_string()).unwrap_or_default()
}

/// Coarse token estimate (~4 chars/token, min 1 for non-empty text). Good enough for the cost log;
/// when an upstream returns real `usage`, that is preferred over this estimate.
pub fn approx_tokens(text: &str) -> i64 {
    let chars = text.chars().count();
    if chars == 0 {
        0
    } else {
        ((chars as f64 / 4.0).ceil() as i64).max(1)
    }
}

/// Sum of [`approx_tokens`] across the prompt messages (role + content).
pub fn prompt_token_estimate(messages: &[ChatMessage]) -> i64 {
    messages
        .iter()
        .map(|m| approx_tokens(&m.role) + approx_tokens(&m.content))
        .sum()
}

/// Build the deterministic OFFLINE stub completion. The answer is synthesized EXTRACTIVELY: the
/// most relevant sentences from the system/context/earlier turns (ranked by keyword overlap with
/// the last user message) are echoed back under a clear stub banner. The response shape is exactly
/// OpenAI's `chat.completion`.
pub fn stub_completion(model: &str, messages: &[ChatMessage]) -> Completion {
    let question = last_user_message(messages);
    let context = gather_context(messages);
    let answer = synthesize_answer(&question, &context);
    let prompt_tokens = prompt_token_estimate(messages);
    let completion_tokens = approx_tokens(&answer);

    let body = json!({
        "id": format!("chatcmpl-{}", random_alnum(24)),
        "object": "chat.completion",
        "created": now_secs(),
        "model": model,
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": answer },
            "finish_reason": "stop"
        }],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens
        }
    })
    .to_string();

    Completion {
        body,
        prompt_tokens,
        completion_tokens,
    }
}

/// Forward the request to a configured upstream OpenAI-compatible endpoint and return its verbatim
/// `chat.completion` JSON. The client `model` is rewritten via the upstream model map; `stream` is
/// forced off. Token counts come from the upstream `usage` when present, else are estimated.
pub async fn forward_upstream(
    client: &reqwest::Client,
    upstream: &Upstream,
    req: &ChatRequest,
) -> Result<Completion, GatewayError> {
    let upstream_model = upstream.map_model(&req.model);
    let mut payload = json!({
        "model": upstream_model,
        "messages": req.messages,
        "stream": false,
    });
    if let Some(t) = req.temperature {
        payload["temperature"] = json!(t);
    }
    if let Some(m) = req.max_tokens {
        payload["max_tokens"] = json!(m);
    }
    if let Some(effort) = &req.reasoning_effort {
        payload["reasoning_effort"] = json!(effort);
    }

    let mut request = client.post(&upstream.url).json(&payload);
    if !upstream.key.is_empty() {
        request = request.bearer_auth(&upstream.key);
    }

    let resp = request
        .send()
        .await
        .map_err(|e| GatewayError::Upstream(e.to_string()))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| GatewayError::Upstream(e.to_string()))?;
    if !status.is_success() {
        return Err(GatewayError::Status {
            status: status.as_u16(),
            detail: text.chars().take(200).collect(),
        });
    }

    // Pull token counts out of the upstream usage block when present; otherwise estimate.
    let (prompt_tokens, completion_tokens) = match serde_json::from_str::<serde_json::Value>(&text)
    {
        Ok(v) => {
            let usage = &v["usage"];
            (
                usage["prompt_tokens"]
                    .as_i64()
                    .unwrap_or_else(|| prompt_token_estimate(&req.messages)),
                usage["completion_tokens"].as_i64().unwrap_or(0),
            )
        }
        Err(e) => return Err(GatewayError::Upstream(format!("invalid upstream JSON: {e}"))),
    };

    Ok(Completion {
        body: text,
        prompt_tokens,
        completion_tokens,
    })
}

/// Forward a NON-STREAMING chat completion through one CHANNEL, translating to/from the channel's
/// outbound wire [`ChannelFormat`]. `openai` forwards verbatim (byte-identical to the pre-format
/// path); `claude` / `gemini` translate the request to that upstream's native protocol and the
/// response back to OpenAI-chat (see [`crate::convert`]). Always returns an OpenAI-shaped
/// [`Completion`], so the caller/client only ever speaks OpenAI.
pub async fn forward_channel(
    channel: &crate::model::Channel,
    req: &ChatRequest,
) -> Result<Completion, GatewayError> {
    let client = build_provider_client(&channel.base_url)
        .await
        .map_err(GatewayError::Upstream)?;
    forward_channel_with_client(&client, channel, req).await
}

/// Forward through a caller-supplied Provider client. Onboarding uses this seam with its shorter
/// probe timeout; normal runtime traffic must use [`forward_channel`] so the egress policy cannot
/// be bypassed.
pub async fn forward_channel_with_client(
    client: &reqwest::Client,
    channel: &crate::model::Channel,
    req: &ChatRequest,
) -> Result<Completion, GatewayError> {
    match channel.channel_format() {
        crate::model::ChannelFormat::OpenAI => {
            forward_upstream(client, &channel.to_upstream(), req).await
        }
        crate::model::ChannelFormat::Claude => forward_claude(client, channel, req).await,
        crate::model::ChannelFormat::Gemini => forward_gemini(client, channel, req).await,
    }
}

/// Forward embeddings through the same pinned, no-redirect Provider client as chat traffic.
pub async fn forward_channel_embeddings(
    channel: &crate::model::Channel,
    model: &str,
    inputs: &[String],
) -> Result<Embeddings, GatewayError> {
    let client = build_provider_client(&channel.base_url)
        .await
        .map_err(GatewayError::Upstream)?;
    forward_upstream_embeddings(&client, &channel.to_upstream(), model, inputs).await
}

/// Start an OpenAI-compatible Provider stream without permitting redirects or DNS rebinding.
pub async fn forward_channel_stream(
    channel: &crate::model::Channel,
    req: &ChatRequest,
) -> Result<reqwest::Response, GatewayError> {
    let client = build_provider_client(&channel.base_url)
        .await
        .map_err(GatewayError::Upstream)?;
    forward_upstream_stream(&client, &channel.to_upstream(), req).await
}

/// The channel-mapped upstream model name for `req` (the channel's `model_mapping`, verbatim
/// fallback) — shared by the Claude/Gemini forwarders.
fn mapped_model(channel: &crate::model::Channel, req: &ChatRequest) -> String {
    channel
        .mapping()
        .get(&req.model)
        .cloned()
        .unwrap_or_else(|| req.model.clone())
}

/// Forward to a `format = claude` upstream: OpenAI-chat -> Anthropic Messages request, POST with
/// the `x-api-key` + `anthropic-version` headers, then Anthropic response -> OpenAI-chat.
async fn forward_claude(
    client: &reqwest::Client,
    channel: &crate::model::Channel,
    req: &ChatRequest,
) -> Result<Completion, GatewayError> {
    let model = mapped_model(channel, req);
    let reasoning = crate::convert::reasoning_from_effort(req.reasoning_effort.as_deref());
    let payload = crate::convert::chat_to_claude_request(&model, req, &reasoning);
    let mut request = client
        .post(channel.claude_url())
        .header("anthropic-version", "2023-06-01")
        .json(&payload);
    if !channel.api_key.is_empty() {
        request = request.header("x-api-key", channel.api_key.as_str());
    }
    let text = send_and_read(request).await?;
    let body = crate::convert::claude_response_to_openai(&text, &req.model);
    let (_, prompt_tokens, completion_tokens) = extract_content_and_usage(&body);
    Ok(Completion {
        body,
        prompt_tokens,
        completion_tokens,
    })
}

/// Forward to a `format = gemini` upstream: OpenAI-chat -> Gemini `generateContent` request, POST
/// with the `x-goog-api-key` header, then Gemini response -> OpenAI-chat. Text-first; FUNCTION
/// CALLING is unsupported (new-api's own note).
async fn forward_gemini(
    client: &reqwest::Client,
    channel: &crate::model::Channel,
    req: &ChatRequest,
) -> Result<Completion, GatewayError> {
    let model = mapped_model(channel, req);
    let reasoning = crate::convert::reasoning_from_effort(req.reasoning_effort.as_deref());
    let payload = crate::convert::chat_to_gemini_request(req, &reasoning);
    let mut request = client.post(channel.gemini_url(&model, false)).json(&payload);
    if !channel.api_key.is_empty() {
        request = request.header("x-goog-api-key", channel.api_key.as_str());
    }
    let text = send_and_read(request).await?;
    let body = crate::convert::gemini_response_to_openai(&text, &req.model);
    let (_, prompt_tokens, completion_tokens) = extract_content_and_usage(&body);
    Ok(Completion {
        body,
        prompt_tokens,
        completion_tokens,
    })
}

/// Send a prepared request and read its body, mapping transport errors + non-2xx status onto
/// [`GatewayError`] exactly like [`forward_upstream`].
async fn send_and_read(request: reqwest::RequestBuilder) -> Result<String, GatewayError> {
    let resp = request
        .send()
        .await
        .map_err(|e| GatewayError::Upstream(e.to_string()))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| GatewayError::Upstream(e.to_string()))?;
    if !status.is_success() {
        return Err(GatewayError::Status {
            status: status.as_u16(),
            detail: text.chars().take(200).collect(),
        });
    }
    Ok(text)
}

/// The model name to record / advertise for stub mode.
pub fn stub_model() -> &'static str {
    STUB_MODEL
}

/// The embeddings model name to record / advertise for stub mode.
pub fn embedding_stub_model() -> &'static str {
    EMBEDDING_STUB_MODEL
}

// ---------------------------------------------------------------------------
// Embeddings (`POST /v1/embeddings`)
// ---------------------------------------------------------------------------

/// The `input` field of an embeddings request: a single string OR an array of strings (OpenAI
/// accepts both). Deserialized untagged — a JSON string becomes [`Single`], a JSON array becomes
/// [`Batch`].
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum EmbeddingInput {
    Single(String),
    Batch(Vec<String>),
}

impl EmbeddingInput {
    /// Normalize to the list form (a single string becomes a one-element batch).
    pub fn into_vec(self) -> Vec<String> {
        match self {
            EmbeddingInput::Single(s) => vec![s],
            EmbeddingInput::Batch(v) => v,
        }
    }
}

/// An inbound `POST /v1/embeddings` body. Only the fields Relay acts on are typed.
#[derive(Clone, Debug, Deserialize)]
pub struct EmbeddingRequest {
    pub model: String,
    pub input: EmbeddingInput,
}

/// The result of serving one embeddings request: the full `list`-of-`embedding` JSON to return,
/// plus the prompt-token count for the request log.
#[derive(Clone, Debug)]
pub struct Embeddings {
    pub body: String,
    pub prompt_tokens: i64,
}

/// Deterministic request identity for the embeddings log row: lowercase-hex SHA-256 of the model
/// and every input, separated by a control byte so distinct inputs can never collide by
/// concatenation. Never carries the raw text into the log (only the hash is stored).
pub fn embedding_hash(model: &str, inputs: &[String]) -> String {
    let mut h = Sha256::new();
    h.update(model.as_bytes());
    h.update([0x1e]); // record separator
    for s in inputs {
        h.update(s.as_bytes());
        h.update([0x1e]);
    }
    hex::encode(h.finalize())
}

/// The deterministic OFFLINE stub embedding for one text: a purely-local, fixed-dimension
/// feature-hashing (hashing-trick) bag-of-words vector, L2-normalized. Every token is lowercased,
/// SHA-256 hashed, mapped into one of [`EMBEDDING_DIM`] buckets with a hash-derived sign, and
/// accumulated; the result is L2-normalized so cosine similarity is well defined. Fully stable and
/// reproducible with no network — the embeddings analogue of the chat stub. Empty / token-free text
/// yields the zero vector (norm 0, left unnormalized).
pub fn stub_embedding(text: &str) -> Vec<f32> {
    let mut vec = vec![0f32; EMBEDDING_DIM];
    for token in embed_tokens(text) {
        let digest = Sha256::digest(token.as_bytes());
        // Bucket index from the first 4 bytes; sign from the low bit of the 5th byte.
        let idx = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) as usize
            % EMBEDDING_DIM;
        let sign = if digest[4] & 1 == 0 { 1.0 } else { -1.0 };
        vec[idx] += sign;
    }
    l2_normalize(&mut vec);
    vec
}

/// Build the deterministic OFFLINE embeddings response for a batch of inputs. Shape is exactly
/// OpenAI's `{ object:"list", data:[{object:"embedding", index, embedding:[f32...]}], model, usage }`.
pub fn stub_embeddings(model: &str, inputs: &[String]) -> Embeddings {
    let prompt_tokens: i64 = inputs.iter().map(|s| approx_tokens(s)).sum();
    let data: Vec<serde_json::Value> = inputs
        .iter()
        .enumerate()
        .map(|(i, s)| {
            json!({
                "object": "embedding",
                "index": i,
                "embedding": stub_embedding(s),
            })
        })
        .collect();
    let body = json!({
        "object": "list",
        "data": data,
        "model": model,
        "usage": {
            "prompt_tokens": prompt_tokens,
            "total_tokens": prompt_tokens
        }
    })
    .to_string();
    Embeddings {
        body,
        prompt_tokens,
    }
}

/// Forward an embeddings request to the configured upstream OpenAI-compatible endpoint (derived
/// from the chat URL via [`Upstream::embeddings_url`]) and return its verbatim response. The client
/// `model` is rewritten via the upstream model map. Token count comes from the upstream `usage`
/// when present, else is estimated.
pub async fn forward_upstream_embeddings(
    client: &reqwest::Client,
    upstream: &Upstream,
    model: &str,
    inputs: &[String],
) -> Result<Embeddings, GatewayError> {
    let upstream_model = upstream.map_model(model);
    let payload = json!({ "model": upstream_model, "input": inputs });

    let mut request = client.post(upstream.embeddings_url()).json(&payload);
    if !upstream.key.is_empty() {
        request = request.bearer_auth(&upstream.key);
    }

    let resp = request
        .send()
        .await
        .map_err(|e| GatewayError::Upstream(e.to_string()))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| GatewayError::Upstream(e.to_string()))?;
    if !status.is_success() {
        return Err(GatewayError::Status {
            status: status.as_u16(),
            detail: text.chars().take(200).collect(),
        });
    }

    let prompt_tokens = match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(v) => v["usage"]["prompt_tokens"]
            .as_i64()
            .unwrap_or_else(|| inputs.iter().map(|s| approx_tokens(s)).sum()),
        Err(e) => return Err(GatewayError::Upstream(format!("invalid upstream JSON: {e}"))),
    };

    Ok(Embeddings {
        body: text,
        prompt_tokens,
    })
}

/// Lowercased alphanumeric tokens of `text` (the bag-of-words basis for the stub embedding).
fn embed_tokens(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
        .collect()
}

/// L2-normalize a vector in place. A zero vector (norm 0, e.g. empty text) is left untouched so no
/// division by zero occurs.
fn l2_normalize(vec: &mut [f32]) {
    let norm = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in vec.iter_mut() {
            *x /= norm;
        }
    }
}

// ---------------------------------------------------------------------------
// Streaming (Server-Sent Events)
// ---------------------------------------------------------------------------

/// Pull the assistant `content` and the `usage` token counts out of a full `chat.completion` JSON
/// body (a cached row or a freshly built stub). Missing fields degrade to empty / `0` rather than
/// erroring, so a streamed cache hit never 500s.
pub fn extract_content_and_usage(body: &str) -> (String, i64, i64) {
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => {
            let content = v["choices"][0]["message"]["content"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let prompt_tokens = v["usage"]["prompt_tokens"].as_i64().unwrap_or(0);
            let completion_tokens = v["usage"]["completion_tokens"].as_i64().unwrap_or(0);
            (content, prompt_tokens, completion_tokens)
        }
        Err(_) => (String::new(), 0, 0),
    }
}

/// Render a complete OpenAI-style SSE stream for an already-known `content` string: a first chunk
/// carrying the assistant `role`, one `delta.content` chunk per whitespace-delimited token (so a
/// streaming client surfaces the answer token-by-token and the concatenated deltas reproduce
/// `content` byte-for-byte), a final `finish_reason:"stop"` chunk, a `stream_options.include_usage`
/// style usage chunk (empty `choices` + a `usage` object — the exact shape an OpenAI upstream
/// emits), and the terminating `data: [DONE]`. Deterministic — the offline stub's SSE stream.
pub fn content_to_sse(
    model: &str,
    content: &str,
    prompt_tokens: i64,
    completion_tokens: i64,
) -> String {
    let id = format!("chatcmpl-{}", random_alnum(24));
    let created = now_secs();
    let mut out = String::new();
    out.push_str(&sse_chunk(&id, created, model, json!({ "role": "assistant" }), None));
    // `split_inclusive(' ')` keeps each token's trailing space, so concatenation is lossless even
    // across newlines; an empty answer simply emits no content chunks.
    for token in content.split_inclusive(' ') {
        out.push_str(&sse_chunk(&id, created, model, json!({ "content": token }), None));
    }
    out.push_str(&sse_chunk(&id, created, model, json!({}), Some("stop")));
    // The explicit usage chunk, so a streaming consumer — and Relay's own accounting tee — reads
    // authoritative token counts instead of estimating (mirrors an upstream honoring
    // `stream_options.include_usage`).
    let usage = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens
        }
    });
    out.push_str(&format!("data: {usage}\n\n"));
    out.push_str("data: [DONE]\n\n");
    out
}

/// Token usage attributed to one STREAMED request, recovered from the tee'd pass-through bytes
/// after the stream ends. `estimated == false` means an explicit `usage` chunk was parsed
/// (authoritative); `true` means the upstream never emitted one and the counts are estimated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamUsage {
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    /// `true` when no usage chunk was seen and the counts came from the content-length estimate.
    pub estimated: bool,
}

/// Recover token usage from an accumulated SSE stream. Prefers the LAST `usage` object carried by
/// any `data:` chunk (the `stream_options.include_usage` final chunk); when the stream never emits
/// one, falls back to `prompt_estimate` plus [`approx_tokens`] over the concatenated
/// `delta.content` text, marked [`StreamUsage::estimated`]. Unparseable lines are skipped — a
/// malformed or truncated stream degrades to the estimate rather than erroring.
pub fn usage_from_sse(sse: &str, prompt_estimate: i64) -> StreamUsage {
    let mut reported: Option<(i64, i64)> = None;
    let mut content = String::new();
    for line in sse.lines() {
        let Some(payload) = line.strip_prefix("data:").map(str::trim_start) else {
            continue;
        };
        if payload == "[DONE]" {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else {
            continue;
        };
        if let (Some(pt), Some(ct)) = (
            v["usage"]["prompt_tokens"].as_i64(),
            v["usage"]["completion_tokens"].as_i64(),
        ) {
            reported = Some((pt, ct));
        }
        if let Some(c) = v["choices"][0]["delta"]["content"].as_str() {
            content.push_str(c);
        }
    }
    match reported {
        Some((prompt_tokens, completion_tokens)) => StreamUsage {
            prompt_tokens,
            completion_tokens,
            estimated: false,
        },
        None => StreamUsage {
            prompt_tokens: prompt_estimate,
            completion_tokens: approx_tokens(&content),
            estimated: true,
        },
    }
}

/// One `data: {chunk}\n\n` SSE event with the `chat.completion.chunk` envelope.
fn sse_chunk(
    id: &str,
    created: i64,
    model: &str,
    delta: serde_json::Value,
    finish_reason: Option<&str>,
) -> String {
    let obj = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": delta,
            "finish_reason": finish_reason,
        }],
    });
    format!("data: {obj}\n\n")
}

/// Build the upstream `stream:true` payload: model rewritten via the upstream map, sampling
/// parameters copied, and `stream_options.include_usage` injected as `true` when the client did
/// not set it — so the upstream's final SSE chunk carries authoritative token usage for the
/// accounting tee. A client-supplied `stream_options` object is passed through with its explicit
/// `include_usage` respected; a non-object value is dropped (replaced by the injection).
fn stream_payload(upstream: &Upstream, req: &ChatRequest) -> serde_json::Value {
    let upstream_model = upstream.map_model(&req.model);
    let mut payload = json!({
        "model": upstream_model,
        "messages": req.messages,
        "stream": true,
    });
    if let Some(t) = req.temperature {
        payload["temperature"] = json!(t);
    }
    if let Some(m) = req.max_tokens {
        payload["max_tokens"] = json!(m);
    }
    if let Some(effort) = &req.reasoning_effort {
        payload["reasoning_effort"] = json!(effort);
    }
    let mut opts = match &req.stream_options {
        Some(serde_json::Value::Object(m)) => m.clone(),
        _ => serde_json::Map::new(),
    };
    opts.entry("include_usage".to_string()).or_insert(json!(true));
    payload["stream_options"] = serde_json::Value::Object(opts);
    payload
}

/// Forward a streaming request to the configured upstream (`stream:true`, with
/// `stream_options.include_usage` injected via [`stream_payload`]) and return the live response so
/// the handler can pass its SSE body straight through to the client. The client `model` is
/// rewritten via the upstream model map, exactly like [`forward_upstream`]. A connect failure or
/// non-2xx status is surfaced as [`GatewayError`] BEFORE any bytes are streamed (so the handler can
/// still answer `502`); once streaming begins the status is already committed.
pub async fn forward_upstream_stream(
    client: &reqwest::Client,
    upstream: &Upstream,
    req: &ChatRequest,
) -> Result<reqwest::Response, GatewayError> {
    let payload = stream_payload(upstream, req);
    let mut request = client.post(&upstream.url).json(&payload);
    if !upstream.key.is_empty() {
        request = request.bearer_auth(&upstream.key);
    }

    let resp = request
        .send()
        .await
        .map_err(|e| GatewayError::Upstream(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(GatewayError::Status {
            status: status.as_u16(),
            detail: text.chars().take(200).collect(),
        });
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Extractive stub helpers
// ---------------------------------------------------------------------------

/// The text of the last `user` message (the question), trimmed.
fn last_user_message(messages: &[ChatMessage]) -> String {
    messages
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .map(|m| m.content.trim().to_string())
        .unwrap_or_default()
}

/// Concatenated context: every message EXCEPT the final user turn (system primers, prior
/// assistant answers, earlier user turns) — the material the stub draws its answer from.
fn gather_context(messages: &[ChatMessage]) -> String {
    // Index of the last user message, so we can exclude exactly it.
    let last_user_idx = messages
        .iter()
        .enumerate()
        .rev()
        .find(|(_, m)| m.role == "user")
        .map(|(i, _)| i);
    let mut parts = Vec::new();
    for (i, m) in messages.iter().enumerate() {
        if Some(i) == last_user_idx {
            continue;
        }
        let t = m.content.trim();
        if !t.is_empty() {
            parts.push(t);
        }
    }
    parts.join(" ")
}

/// Synthesize the extractive answer: rank context sentences by keyword overlap with the question,
/// echo the best few under the stub banner. Fully deterministic.
fn synthesize_answer(question: &str, context: &str) -> String {
    const BANNER: &str = "[relay-stub: no upstream configured]";
    let keywords = keywords_of(question);
    let sentences = split_sentences(context);

    // Score sentences by overlap; keep original order, take the top 3 scoring > 0.
    let mut scored: Vec<(usize, usize, &str)> = sentences
        .iter()
        .enumerate()
        .map(|(idx, s)| (overlap_score(s, &keywords), idx, *s))
        .filter(|(score, _, _)| *score > 0)
        .collect();
    // Highest score first; ties broken by original order for determinism.
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut chosen: Vec<(usize, &str)> = scored.into_iter().take(3).map(|(_, i, s)| (i, s)).collect();
    chosen.sort_by_key(|(i, _)| *i);

    if chosen.is_empty() {
        if question.is_empty() {
            format!(
                "{BANNER}\nNo user message was provided. Configure RELAY_UPSTREAM_URL to forward \
                 to a real model."
            )
        } else {
            format!(
                "{BANNER}\nYou asked: {q}\nNo upstream model is configured and no supporting \
                 context was supplied, so this is a deterministic extractive stub rather than a \
                 generated answer.",
                q = one_line(question, 400)
            )
        }
    } else {
        let bullets = chosen
            .iter()
            .map(|(_, s)| format!("- {}", one_line(s, 300)))
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            "{BANNER}\nAnswer assembled from the most relevant supplied context:\n{bullets}",
        )
    }
}

/// Lowercase content words of length > 2 (a tiny stopword-free keyword set).
fn keywords_of(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() > 2)
        .map(|w| w.to_ascii_lowercase())
        .collect()
}

/// Count how many of `keywords` appear (as whole lowercased words) in `sentence`.
fn overlap_score(sentence: &str, keywords: &[String]) -> usize {
    let words: Vec<String> = keywords_of(sentence);
    keywords.iter().filter(|k| words.contains(k)).count()
}

/// Split text into trimmed, non-empty sentences on `.`/`!`/`?`/newline boundaries.
fn split_sentences(text: &str) -> Vec<&str> {
    text.split(['.', '!', '?', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Collapse whitespace to single spaces and cap at `max` chars (appending `…` when truncated).
fn one_line(s: &str, max: usize) -> String {
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > max {
        let head: String = collapsed.chars().take(max).collect();
        format!("{}…", head.trim_end())
    } else {
        collapsed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(role: &str, content: &str) -> ChatMessage {
        ChatMessage {
            role: role.to_string(),
            content: content.to_string(),
        }
    }

    #[test]
    fn provider_model_catalogs_are_bounded_normalized_and_sorted() {
        let openai = serde_json::json!({
            "data": [
                { "id": "model-z" },
                { "id": "model-a" },
                { "id": "model-z" },
                { "id": "invalid model" },
                { "missing": "id" }
            ]
        });
        assert_eq!(
            parse_provider_model_catalog(crate::model::ChannelFormat::OpenAI, &openai)
                .unwrap()
                .0,
            vec!["model-a".to_string(), "model-z".to_string()]
        );

        let gemini = serde_json::json!({
            "models": [
                { "name": "models/gemini-z", "supportedGenerationMethods": ["generateContent"] },
                { "name": "models/embed-only", "supportedGenerationMethods": ["embedContent"] },
                { "name": "models/gemini-a" }
            ]
        });
        assert_eq!(
            parse_provider_model_catalog(crate::model::ChannelFormat::Gemini, &gemini)
                .unwrap()
                .0,
            vec!["gemini-a".to_string(), "gemini-z".to_string()]
        );
    }

    #[test]
    fn provider_model_catalog_errors_never_expose_upstream_content() {
        let error = GatewayError::Upstream(
            "Provider model catalog contained invalid JSON including sk-secret".to_string(),
        );
        let (code, detail) = error.safe_diagnostic();
        assert_eq!(code, "invalid_catalog");
        assert!(!detail.contains("sk-secret"));
        assert_eq!(
            parse_provider_model_catalog(
                crate::model::ChannelFormat::Claude,
                &serde_json::json!({ "unexpected": [] })
            )
            .unwrap_err()
            .safe_diagnostic()
            .0,
            "invalid_catalog"
        );

        let partial = serde_json::json!({
            "data": [{ "id": "model-a" }],
            "has_more": true,
            "last_id": "model-a"
        });
        assert!(
            !parse_provider_model_catalog(crate::model::ChannelFormat::Claude, &partial)
                .unwrap()
                .1
        );

        let bounded_page = serde_json::json!({
            "data": (0..MAX_PROVIDER_MODELS)
                .map(|index| serde_json::json!({ "id": format!("model-{index}") }))
                .collect::<Vec<_>>()
        });
        let (models, complete) =
            parse_provider_model_catalog(crate::model::ChannelFormat::OpenAI, &bounded_page)
                .unwrap();
        assert_eq!(models.len(), MAX_PROVIDER_MODELS);
        assert!(!complete, "a full bounded page cannot prove catalog completeness");
    }

    #[test]
    fn prompt_hash_is_order_sensitive_and_stable() {
        let a = vec![msg("user", "hello")];
        let b = vec![msg("user", "hello")];
        let c = vec![msg("user", "Hello")];
        assert_eq!(prompt_hash("m", &a, None, None), prompt_hash("m", &b, None, None));
        assert_ne!(prompt_hash("m", &a, None, None), prompt_hash("m", &c, None, None));
        assert_ne!(prompt_hash("m1", &a, None, None), prompt_hash("m2", &a, None, None));
    }

    #[test]
    fn prompt_hash_folds_in_sampling_params() {
        let m = vec![msg("user", "hello")];
        // temperature=0 and temperature=1.5 over identical messages must NOT collide.
        assert_ne!(
            prompt_hash("m", &m, Some(0.0), None),
            prompt_hash("m", &m, Some(1.5), None)
        );
        // max_tokens changes the key too.
        assert_ne!(
            prompt_hash("m", &m, Some(0.0), Some(16)),
            prompt_hash("m", &m, Some(0.0), Some(256))
        );
        // Omitting a parameter (None) is distinct from any present value, and stable.
        assert_ne!(
            prompt_hash("m", &m, None, None),
            prompt_hash("m", &m, Some(0.0), None)
        );
        assert_eq!(
            prompt_hash("m", &m, Some(0.7), Some(64)),
            prompt_hash("m", &m, Some(0.7), Some(64))
        );
    }

    #[test]
    fn stub_shape_is_openai_compatible() {
        let messages = vec![
            msg("system", "The capital of France is Paris. Berlin is in Germany."),
            msg("user", "What is the capital of France?"),
        ];
        let c = stub_completion("relay-stub", &messages);
        let v: serde_json::Value = serde_json::from_str(&c.body).unwrap();
        assert_eq!(v["object"], "chat.completion");
        assert_eq!(v["choices"][0]["message"]["role"], "assistant");
        assert_eq!(v["choices"][0]["finish_reason"], "stop");
        let content = v["choices"][0]["message"]["content"].as_str().unwrap();
        assert!(content.contains("[relay-stub: no upstream configured]"));
        // The most relevant context sentence (mentioning France/Paris) is echoed.
        assert!(content.to_lowercase().contains("paris"));
        assert!(c.prompt_tokens > 0);
        assert_eq!(
            v["usage"]["total_tokens"].as_i64().unwrap(),
            c.prompt_tokens + c.completion_tokens
        );
    }

    #[test]
    fn stub_handles_no_context() {
        let messages = vec![msg("user", "anything at all here")];
        let c = stub_completion("relay-stub", &messages);
        let v: serde_json::Value = serde_json::from_str(&c.body).unwrap();
        let content = v["choices"][0]["message"]["content"].as_str().unwrap();
        assert!(content.contains("deterministic extractive stub"));
    }

    #[test]
    fn sse_reconstructs_content_and_terminates() {
        let content = "Hello there, general kenobi.\nA new line too.";
        let sse = content_to_sse("relay-stub", content, 11, 12);
        // Terminates with [DONE].
        assert!(sse.trim_end().ends_with("data: [DONE]"));

        // Parse each `data:` chunk; the role chunk first, deltas reconstruct the content exactly,
        // a chunk carries finish_reason="stop", and a usage chunk reports the token counts.
        let mut rebuilt = String::new();
        let mut saw_role = false;
        let mut saw_stop = false;
        let mut saw_usage = false;
        for line in sse.lines().filter(|l| l.starts_with("data: ")) {
            let payload = line.trim_start_matches("data: ");
            if payload == "[DONE]" {
                continue;
            }
            let v: serde_json::Value = serde_json::from_str(payload).unwrap();
            assert_eq!(v["object"], "chat.completion.chunk");
            let delta = &v["choices"][0]["delta"];
            if delta["role"] == "assistant" {
                saw_role = true;
            }
            if let Some(c) = delta["content"].as_str() {
                rebuilt.push_str(c);
            }
            if v["choices"][0]["finish_reason"] == "stop" {
                saw_stop = true;
            }
            if v["usage"].is_object() {
                saw_usage = true;
                assert_eq!(v["usage"]["prompt_tokens"], 11);
                assert_eq!(v["usage"]["completion_tokens"], 12);
                assert_eq!(v["usage"]["total_tokens"], 23);
                assert!(v["choices"].as_array().unwrap().is_empty());
            }
        }
        assert!(saw_role, "first chunk must announce the assistant role");
        assert!(saw_stop, "a chunk must carry finish_reason=stop");
        assert!(saw_usage, "a usage chunk must report the token counts");
        assert_eq!(rebuilt, content, "concatenated deltas must reproduce the content");
    }

    #[test]
    fn usage_from_sse_prefers_reported_usage() {
        let sse = content_to_sse("relay-stub", "hello world out there", 7, 3);
        // The explicit usage chunk wins; the prompt estimate is ignored.
        assert_eq!(
            usage_from_sse(&sse, 999),
            StreamUsage {
                prompt_tokens: 7,
                completion_tokens: 3,
                estimated: false
            }
        );
    }

    #[test]
    fn usage_from_sse_estimates_when_usage_never_emitted() {
        // A stream whose chunks never carry usage (an upstream ignoring include_usage): the
        // completion count is estimated from the accumulated delta content and MARKED estimated.
        let sse = concat!(
            "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"},\"finish_reason\":null}]}\n\n",
            "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"twelve chars\"},\"finish_reason\":null}]}\n\n",
            "data: not-json-keepalive\n\n",
            "data: [DONE]\n\n",
        );
        let u = usage_from_sse(sse, 42);
        assert!(u.estimated, "missing usage chunk must be marked estimated");
        assert_eq!(u.prompt_tokens, 42);
        assert_eq!(u.completion_tokens, approx_tokens("twelve chars"));
    }

    #[test]
    fn stream_payload_injects_include_usage_only_when_absent() {
        let upstream = Upstream {
            url: "http://x/v1/chat/completions".to_string(),
            key: String::new(),
            model_map: std::collections::HashMap::new(),
        };
        let req = ChatRequest {
            model: "m".to_string(),
            messages: vec![msg("user", "hi")],
            temperature: Some(0.5),
            max_tokens: None,
            stream: Some(true),
            stream_options: None,
            reasoning_effort: None,
        };
        // Absent stream_options: include_usage is injected.
        let p = stream_payload(&upstream, &req);
        assert_eq!(p["stream"], json!(true));
        assert_eq!(p["temperature"], json!(0.5));
        assert_eq!(p["stream_options"]["include_usage"], json!(true));

        // A client-set include_usage:false is respected (injection only fills the absence).
        let explicit = ChatRequest {
            stream_options: Some(json!({ "include_usage": false })),
            ..req.clone()
        };
        let p = stream_payload(&upstream, &explicit);
        assert_eq!(p["stream_options"]["include_usage"], json!(false));

        // A non-object stream_options is dropped and replaced by the injection.
        let garbage = ChatRequest {
            stream_options: Some(json!("bogus")),
            ..req
        };
        let p = stream_payload(&upstream, &garbage);
        assert_eq!(p["stream_options"]["include_usage"], json!(true));
    }

    #[test]
    fn stub_embedding_is_deterministic_and_normalized() {
        let a = stub_embedding("The quick brown fox");
        let b = stub_embedding("The quick brown fox");
        // Determinism: identical text -> byte-identical vector.
        assert_eq!(a, b);
        // Fixed dimensionality.
        assert_eq!(a.len(), EMBEDDING_DIM);
        // L2-normalized (unit length) for non-empty text.
        let norm = a.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-5, "expected unit norm, got {norm}");
        // Different text -> different vector.
        let c = stub_embedding("a completely different sentence entirely");
        assert_ne!(a, c);
        // Case / punctuation fold to the same tokens -> identical vector.
        assert_eq!(stub_embedding("HELLO, world!"), stub_embedding("hello world"));
    }

    #[test]
    fn stub_embedding_empty_is_zero_vector() {
        let z = stub_embedding("");
        assert_eq!(z.len(), EMBEDDING_DIM);
        assert!(z.iter().all(|x| *x == 0.0));
    }

    #[test]
    fn stub_embeddings_response_shape_is_openai_compatible() {
        let inputs = vec!["first text".to_string(), "second text".to_string()];
        let e = stub_embeddings("relay-embed-stub", &inputs);
        let v: serde_json::Value = serde_json::from_str(&e.body).unwrap();
        assert_eq!(v["object"], "list");
        assert_eq!(v["model"], "relay-embed-stub");
        let data = v["data"].as_array().unwrap();
        assert_eq!(data.len(), 2);
        assert_eq!(data[0]["object"], "embedding");
        assert_eq!(data[0]["index"], 0);
        assert_eq!(data[1]["index"], 1);
        assert_eq!(data[0]["embedding"].as_array().unwrap().len(), EMBEDDING_DIM);
        assert_eq!(
            v["usage"]["total_tokens"].as_i64().unwrap(),
            v["usage"]["prompt_tokens"].as_i64().unwrap()
        );
        assert_eq!(v["usage"]["prompt_tokens"].as_i64().unwrap(), e.prompt_tokens);
        assert!(e.prompt_tokens > 0);
    }

    #[test]
    fn embedding_input_accepts_string_and_array() {
        let single: EmbeddingInput = serde_json::from_str(r#""just one""#).unwrap();
        assert_eq!(single.into_vec(), vec!["just one".to_string()]);
        let batch: EmbeddingInput = serde_json::from_str(r#"["a","b"]"#).unwrap();
        assert_eq!(batch.into_vec(), vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn extract_content_and_usage_reads_completion() {
        let messages = vec![
            msg("system", "Paris is the capital of France."),
            msg("user", "What is the capital of France?"),
        ];
        let c = stub_completion("relay-stub", &messages);
        let (content, pt, ct) = extract_content_and_usage(&c.body);
        assert!(content.to_lowercase().contains("paris"));
        assert_eq!(pt, c.prompt_tokens);
        assert_eq!(ct, c.completion_tokens);
        // Garbage body degrades to empty / zero, never panics.
        assert_eq!(extract_content_and_usage("not json"), (String::new(), 0, 0));
    }
}
