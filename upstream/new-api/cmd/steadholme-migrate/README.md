# Steadholme Relay migration

`steadholme-migrate` imports the retired Steadholme Relay PostgreSQL data into
an already initialized NewAPI PostgreSQL database.

The command is dry-run by default:

```bash
export LEGACY_RELAY_DATABASE_URL='postgres://...'
export NEWAPI_DATABASE_URL='postgres://...'
go run ./cmd/steadholme-migrate
```

Review the aggregate counts, take database backups, stop legacy writes, and
then apply the same snapshot-compatible migration:

```bash
go run ./cmd/steadholme-migrate --apply
```

Safety properties:

- Both DSNs are mandatory and an advisory-lock identity probe refuses aliases
  that resolve to the same PostgreSQL database.
- Output contains only aggregate counts; DSNs, subjects, hashes, and token
  placeholders are never printed.
- The source transaction is read-only and repeatable-read. The target applies
  atomically under a serializable transaction and a migration advisory lock.
- Sluice users and SHA-256 legacy token hashes are imported idempotently.
  Re-running does not refill a token's mutable remaining quota or a user's
  consumed quota.
- Revocation, expiry, remaining micro-USD spend caps, and current-month USD
  budgets become NewAPI token state. Token-count-only monthly budgets are
  retained in `steadholme_legacy_token_policies` for operator review because
  NewAPI does not have an equivalent per-token monthly token-count field.
- Request prompts and prompt hashes are not copied. Historical token counts
  and exact integer micro-USD cost are available through `/v1/usage`.
- Legacy `channels` are deliberately not imported. CPA and the independent
  embedding channel are created by NewAPI's declarative bootstrap.
