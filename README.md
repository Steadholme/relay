# Relay — sovereign LLM gateway (OpenAI-compatible)

One audited, cached, rate-limited front door to LLMs for the whole HOLDFAST estate. Internal
services (Grimoire) call it over the holdfast network; the user can also call it externally with a
minted API key. With no upstream configured it serves a deterministic **offline stub** so the
estate stays functional.

## Surfaces (route split — loom/cellar precedent)

Relay lives at `ai.w33d.xyz`, split at the Sluice gateway:

- `/` — **web console** (`auth=sso`). Trusts the gateway-injected `X-Auth-Subject` / `X-Auth-Email`.
  List/create/revoke *your* API keys (plaintext shown once), recent request log, cache hit-rate,
  upstream status.
- `/v1/` — **OpenAI-compatible gateway** (`auth=public` at the gateway). Relay does its OWN bearer
  auth here: `Authorization: Bearer <relay key>`, verified by SHA-256 against `api_keys.key_hash`.

## Endpoints

| Method | Path                     | Auth            | Notes |
|--------|--------------------------|-----------------|-------|
| GET    | `/healthz`               | none            | `200 ok` (container HEALTHCHECK). |
| GET    | `/`                      | sso             | Console dashboard. |
| POST   | `/keys`                  | sso + CSRF      | Mint a key (plaintext shown once). |
| POST   | `/keys/{id}/revoke`      | sso + CSRF      | Revoke an own key. |
| POST   | `/v1/chat/completions`   | relay bearer key| Audited + cached + rate-limited completion. |
| GET    | `/v1/models`             | relay bearer key| List served models. |

`POST /v1/chat/completions` is OpenAI-shaped (`{model, messages, temperature?, max_tokens?,
stream?}`; `stream` is accepted but ignored). It applies a per-key token-bucket rate limit, looks
up the response cache (`sha256(model+messages)`), and on a miss either forwards to the configured
upstream or serves the deterministic extractive stub.

## Configuration (env)

| Var | Default | Meaning |
|-----|---------|---------|
| `BIND_ADDR` | `0.0.0.0:9080` | Listen address. |
| `RELAY_STORE` | `memory` | `memory` or `postgres`. |
| `RELAY_DATABASE_URL` | — | Required when `RELAY_STORE=postgres` (db `relay`). |
| `RELAY_UPSTREAM_URL` | — | Full upstream chat-completions URL. Unset ⇒ stub mode. |
| `RELAY_UPSTREAM_KEY` | — | Bearer key sent to the upstream. |
| `RELAY_UPSTREAM_MODEL_MAP` | — | `alias=real,alias2=real2` model rewrite. |
| `RELAY_RATE_CAPACITY` | `60` | Per-key token-bucket burst capacity. |
| `RELAY_RATE_REFILL_PER_SEC` | `1.0` | Per-key refill rate (tokens/second). |
| `AUDIT_ENABLED` | off | Enable the non-blocking Watchtower audit emitter. |
| `WATCHTOWER_URL` | — | e.g. `http://watchtower:8500`. |
| `AUDIT_INGEST_TOKEN` | — | Bearer token for Watchtower ingest. |

Boots with **zero config** (in-memory store, stub completions, audit off).

## Storage (portable standard SQL)

`api_keys`, `request_log`, `cache` — TEXT / BIGINT / BOOLEAN only, `INSERT .. ON CONFLICT`, plain
indexes. No JSONB/array/SERIAL/vendor types, so the same statements run unchanged on FusionDB over
pgwire. Runtime sqlx queries (no compile-time macros); rustls (no OpenSSL).

## Audit

Emits `relay.request` (model, cached, token counts), `relay.rate_limited`, `relay.key_create`,
`relay.key_revoke` to Watchtower via a bounded-queue, fire-and-forget emitter. Watchtower being
down NEVER blocks a request. No prompt/completion text ever rides an event.

## Build / test

```
CARGO_BUILD_JOBS=2 cargo check --all-targets
cargo test
```
