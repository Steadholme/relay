# CPA Management Center asset

This directory vendors the SSO-only CPA operator console used by the W33D gateway.

## Pin and provenance

- Upstream: `router-for-me/Cli-Proxy-API-Management-Center`
- Release: `v1.21.4`
- Source commit: `30478c539c1f06649ac78deebeff6cfc227bbe22`
- Official release asset size: `2711374` bytes
- Official release asset SHA256: `1d885552cc2d12b98613f31f2bc326e321c81dcbb792afb1e0b0066ecb74028e`
- W33D patched asset size: `1981904` bytes
- W33D patched asset SHA256: `88e1c7d0d0586d8e305e4ee18a61f57236ba1fffbfa89182cf7832bc83218a8f`
- Build image: `oven/bun:1.3.14@sha256:e10577f0db68676a7024391c6e5cb4b879ebd17188ab750cf10024a6d700e5c4`

The upstream release asset hash records provenance. `management.html` is rebuilt from the
tagged source after applying `trusted-gateway.patch`, so its hash intentionally differs.

## W33D patch contract

The patch enables a compile-time trusted-gateway mode that:

- bootstraps against same-origin `/v0/management/auth-files` without a browser management key;
- removes management-key and custom-base persistence and clears legacy login storage;
- exposes only OAuth and sanitized auth-file routes in the panel navigation;
- removes plugin discovery, Vertex upload, provider-key, config, logs, and system UI paths;
- hides the local CPA logout action because Sluice owns the browser session;
- renders a distinct 403 (policy deny, no retry) and 503 (authorization authority
  unavailable, manual retry) state whenever the sidecar returns those statuses, and marks
  handler-less functions (account create, credential secret-view/download, prefix-proxy,
  audit read) as not registered with a read-only note and no submittable form;
- starts OAuth Connect with browser `POST /v0/management/{provider}-auth-url` (parameters
  stay in the query string), matching the registered browser adapter; the sidecar rewrites
  it to the raw upstream GET and the Connect response keeps the same `{ url, state }` shape.
  Trusted builds never send the raw management GET for auth-url;
- replaces the quota section with the same read-only not-registered note: quota reads
  through the unregistered `/api-call` proxy, which trusted builds never emit (the URL
  string is absent from the built bundle) and which is also guarded at runtime;
- ships a bilingual `<noscript>` fallback that grants no access without JavaScript.

The sidecar remains the security boundary. It verifies Sluice identity and route attestation,
injects the server-side management secret, projects auth-file responses, and default-denies
all other Management API paths.

## Rebuild

From a clean checkout of the pinned upstream commit:

```sh
git apply /path/to/trusted-gateway.patch
bun install --frozen-lockfile
VERSION=v1.21.4 VITE_W33D_TRUSTED_GATEWAY=true bun run verify
cp dist/index.html management.html
sha256sum management.html
```

The final HTML contains one inline module script and one inline style element. Their CSP hashes
are pinned in `cpa-sidecar/server.go` and must be recalculated whenever the asset changes:

- Script: `sha256-Ht5GaG51hN68+5Ag5mKAg7cFQzjWMwNH5LFKmCD8b1Y=`
- Style: `sha256-WL9eswYHkLb5fANAyn9PxaOtNQ0ZM2IaI6ZVQBYhGuI=`

