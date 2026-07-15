# Relay — Steadholme AI Gateway

Relay is the sovereign, OpenAI-compatible AI traffic plane for the Steadholme estate. It gives
developers one endpoint and one metered credential contract while operators control Providers,
model aliases, routing groups, failover, pricing, and request evidence. With no Provider rows or
environment upstream configured it serves a deterministic **offline stub** so local development
and dependent services remain functional.

## Product workspaces and route split

Relay lives at `ai.w33d.xyz`, split at the Sluice gateway:

- `/`, `/playground`, `/models`, `/keys`, `/usage` — **Developer Workspace** (`auth=sso`). Browser
  routes require the gateway's signed `X-Auth-Subject` contract whenever `GATEWAY_HMAC_KEY` is set.
  Developers get live route readiness, model discovery, scoped API keys, usage, cost, and request
  evidence. Key plaintext is shown once; only its SHA-256 hash is stored.
- `/admin`, `/admin/providers`, `/admin/routing`, `/admin/logs` — **Operator Control Plane**
  (`auth=sso` plus `admins` or `infra-admins`). Provider health is based on recorded probes rather
  than a decorative “online” label. All mutations keep SSR forms, CSRF, authorization, and audit.
- `/admin/providers/new` — guided Provider onboarding. The enhanced four-step flow keeps the
  credential inside the browser form, discovers a bounded upstream model catalog with an explicit
  Available to add / Configured / Not returned preview, performs a stateless preflight, and only
  enables Publish after a pass. Discovery only changes the browser draft after an operator applies
  a selection; partial catalogs preserve unobserved configured models, and missing models are never
  auto-deleted. The final POST repeats the real one-token probe before
  writing a Provider row; failed discovery/preflight never activates channel mode. No-JavaScript
  keeps manual model entry as one ordinary form and relies on the same server-side publish gate.
- `/v1/` — **OpenAI-compatible gateway** (`auth=public` at the gateway). Relay does its OWN bearer
  auth here: `Authorization: Bearer <relay key>`, verified by SHA-256 against `api_keys.key_hash`.

Ordinary Developer pages do not emit Operator links. `/healthz` and `/v1/*` intentionally remain
outside browser SSO; the former is a liveness probe and the latter authenticates with Relay keys.

## UI contract

Relay is a calm operations console built on the Odyssey foundation. Odyssey supplies tokens,
focus behavior, reduced-motion support, and accessibility defaults; Relay owns its information
architecture, page composition, and product-specific components.

- Navigation communicates workspace and current location without decorative traffic animation.
- Page headers use a stable lead/action layout, readable line lengths, and sentence-case labels.
- Color identifies status, selection, focus, and primary actions instead of decorating every card.
- Provider onboarding follows API format → connection → models and policy → review, with explicit
  draft, preflight, and publish states.
- Mobile keeps the current page visible, moves preferences into the account menu, and uses concise
  bottom-navigation labels that remain legible at 320 px.

## Endpoints

| Method | Path                     | Auth            | Notes |
|--------|--------------------------|-----------------|-------|
| GET    | `/healthz`               | none            | `200 ok` (container HEALTHCHECK). |
| GET    | `/`                      | signed sso      | Developer overview and live route readiness. |
| GET    | `/playground`            | signed sso      | No-code completion playground. |
| GET    | `/models`                | signed sso      | Published model catalog. |
| GET    | `/keys`                  | signed sso      | API-key onboarding and inventory. |
| POST   | `/keys`                  | sso + CSRF      | Mint a key (plaintext shown once). |
| POST   | `/keys/{id}/revoke`      | sso + CSRF      | Revoke an own key. |
| GET    | `/usage`                 | signed sso      | Owner-scoped usage, spend, latency, and request evidence. |
| GET    | `/admin/providers`       | signed sso + admin | Provider inventory, health, and onboarding. |
| GET    | `/admin/providers/new`   | signed sso + admin | API format → connection → models and policy → review workflow. |
| POST   | `/admin/providers/preflight.json` | signed sso + admin + CSRF | Stateless Provider connectivity and credential check. |
| POST   | `/admin/providers/discover.json` | signed sso + admin + CSRF | Stateless, bounded upstream model catalog and draft diff. |
| GET    | `/admin/routing`         | signed sso + admin | Aliases, groups, and model pricing. |
| GET    | `/admin/logs`            | signed sso + admin | Estate-wide request audit view. |
| POST   | `/v1/chat/completions`   | relay bearer key| Audited + cached + rate-limited completion. |
| POST   | `/v1/messages`           | relay bearer key| Anthropic Messages-compatible completion. |
| POST   | `/v1/embeddings`         | relay bearer key| OpenAI-compatible embeddings. |
| GET    | `/v1/models`             | relay bearer key| List served models. |
| GET    | `/v1/usage`              | relay bearer key| Usage for the current key. |

`POST /v1/chat/completions` is OpenAI-shaped (`{model, messages, temperature?, max_tokens?,
stream?}`). It applies a per-key token-bucket rate limit, looks up the response cache
(`sha256(model+messages)`), and on a miss either forwards to the configured upstream or serves the
deterministic extractive stub.

- **Non-streaming** (`stream` unset/false): a single `chat.completion` JSON, exactly as before.
- **Streaming** (`stream:true`): a `text/event-stream` of OpenAI `chat.completion.chunk` deltas
  (`data: {choices:[{delta:{content}}]}` … `data: [DONE]`). The stub streams its deterministic
  answer token-by-token; a configured upstream's SSE is passed straight through. A streamed stub
  answer is cached, so a later identical request (streaming or not) is a cache hit.

**Multi-model routing** — `RELAY_UPSTREAM_MODEL_MAP` rewrites the client `model` to the upstream
model and makes `/v1/models` advertise the mapped client names.

**Provider routing** — once any Provider/channel row exists, Relay enters channel mode. It selects
the highest-priority eligible pool, applies same-tier weights, respects routing groups and model
mapping, and fails over across Providers. Channel mode deliberately disables the environment/stub
fallback; the UI therefore surfaces enabled-but-unverified rows as a blocking readiness problem.
Publishing the first Provider requires an explicit acknowledgement of this boundary. Provider
URLs must be HTTP(S), cannot contain embedded credentials/query tokens/fragments, and preflight
uses a 15-second, no-redirect client with DNS-resolved addresses pinned for the request. The same
egress policy is rebuilt for live chat, embeddings, streams, health checks, and re-enable actions,
so redirects and later DNS resolution cannot bypass onboarding. Connectivity-changing edits to an
enabled Provider must pass a new probe before persistence; disabled edits clear prior verification
evidence. Metadata, link-local, multicast, unspecified, and production loopback targets are
rejected. Provider response bodies are never persisted or rendered as operational errors because
an upstream can echo request credentials; logs, JSON, and HTML receive status/transport classes.

**Usage & cost** — every served request logs prompt/completion token counts plus an estimated USD
cost (per-model price table `RELAY_PRICE_MAP`, default `0`). The console shows per-key usage and
estimated cost.

## Configuration (env)

| Var | Default | Meaning |
|-----|---------|---------|
| `BIND_ADDR` | `0.0.0.0:9080` | Listen address. |
| `RELAY_STORE` | `memory` | `memory` or `postgres`. |
| `RELAY_DATABASE_URL` | — | Required when `RELAY_STORE=postgres` (db `relay`). |
| `RELAY_UPSTREAM_URL` | — | Full upstream chat-completions URL. Unset ⇒ stub mode. |
| `RELAY_UPSTREAM_KEY` | — | Bearer key sent to the upstream. |
| `RELAY_UPSTREAM_MODEL_MAP` | — | `alias=real,alias2=real2` model rewrite. |
| `RELAY_PRICE_MAP` | — | `model=prompt/completion` USD per 1M tokens, e.g. `gpt-4o=2.5/10`. Cost estimate only. |
| `RELAY_RATE_CAPACITY` | `60` | Per-key token-bucket burst capacity. |
| `RELAY_RATE_REFILL_PER_SEC` | `1.0` | Per-key refill rate (tokens/second). |
| `GATEWAY_HMAC_KEY` | — | Enables signed browser identity verification; production startup refuses an empty value. |
| `RELAY_PROVIDER_ALLOW_PRIVATE` | off in production | Allow RFC1918/ULA Provider targets after egress validation; loopback and metadata remain blocked. Dev/test allows private targets. |
| `AUDIT_ENABLED` | off | Enable the non-blocking Watchtower audit emitter. |
| `WATCHTOWER_URL` | — | e.g. `http://watchtower:8500`. |
| `AUDIT_INGEST_TOKEN` | — | Bearer token for Watchtower ingest. |

Boots with **zero config** (in-memory store, stub completions, audit off).

## Storage (portable standard SQL)

The PostgreSQL store owns API keys, request logs, cache entries, Providers/channels, model prices,
credits, redemptions, group ratios, and model aliases. Migrations are additive and idempotent.
Runtime queries use `sqlx` without compile-time macros and rustls without OpenSSL.

## Audit

Emits `relay.request` (model, cached, token counts), `relay.rate_limited`, credential, Provider,
routing, credit, and redemption mutations to Watchtower through a bounded, non-blocking emitter.
Watchtower being down never blocks inference. Prompt and completion text are never persisted in
the request ledger or sent in audit events.

## Build / test

```
CARGO_BUILD_JOBS=2 cargo check --all-targets
cargo test
```
