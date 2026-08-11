# CPA management sidecar

This service is the only browser-facing path to the CPA Management API. It:

- verifies the Sluice identity HMAC without treating groups as authorization;
- verifies the dedicated `cpa-root` / `cpa.w33d.xyz` / `internal` zone attestation;
- verifies a fresh, independently signed Verdict Allow context for exact
  permission `cpa.console.enter` and object `route:cpa-root`;
- performs a fresh Verdict check for every mapped management function and
  deny-overrides every item in an auth-file batch before one upstream request;
- signs the OAuth callback subject/state delegation that CPA verifies before
  its callback and account-create checks;
- requires exact same-origin fetch metadata for state-changing requests;
- verifies the plaintext/bcrypt management credential pair before listening;
- strips browser credentials and injects the server-side CPA management secret;
- exposes an exact OAuth/auth-file allowlist, rejects arbitrary auth metadata
  writes and bulk-delete query shortcuts, and projects auth-file responses;
- sends metadata-only audit events without paths, queries, bodies, codes, or tokens.

Required environment:

- `GATEWAY_HMAC_KEY`
- `GATEWAY_ZONE_HMAC_KEY`
- `GATEWAY_AUTHZ_HMAC_KEY`
- `GATEWAY_AUTHZ_CTX_V2_HMAC_KEY_CURRENT`
- `GATEWAY_AUTHZ_CTX_V2_HMAC_KID_CURRENT`
- `VERDICT_URL`
- `VERDICT_DECISION_TOKEN`
- `CPA_CALLBACK_DELEGATION_HMAC_KEY`
- `CPA_MANAGEMENT_SECRET`
- `CPA_MANAGEMENT_SECRET_BCRYPT`

The optional previous-key rotation window requires both
`GATEWAY_AUTHZ_CTX_V2_HMAC_KEY_PREVIOUS` and
`GATEWAY_AUTHZ_CTX_V2_HMAC_KID_PREVIOUS`. The callback delegation key must use
the same value in CPA upstream and remain distinct from every gateway and
management credential.

The defaults assume `https://cpa.w33d.xyz`, route `cpa-root`, zone `internal`,
permission `cpa.console.enter`, object `route:cpa-root`, and upstream
`http://cpa:8317`.
