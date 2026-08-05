package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	tokenStatusEnabled   = 1
	tokenStatusDisabled  = 2
	tokenStatusExpired   = 3
	tokenStatusExhausted = 4
	logTypeConsume       = 2
	maxQuota             = int64(math.MaxInt32)
	targetMigrationLock  = int64(7_331_429_618_050_825)
)

type migrationSummary struct {
	Owners            int
	Keys              int
	ActiveKeys        int
	RevokedKeys       int
	ExpiredKeys       int
	UsageRows         int64
	TokenBudgetReview int
}

type legacyAPIKey struct {
	ID           string
	Name         string
	KeyHash      string
	OwnerSubject string
	CreatedAt    int64
	RevokedAt    int64
	BudgetTokens int64
	BudgetUSD    float64
	Group        string
	TokenQuota   int64
	ExpiresAt    int64
}

type legacyRequest struct {
	ID               string
	APIKeyID         string
	Model            string
	PromptTokens     int64
	CompletionTokens int64
	CostUSD          float64
	CostMicroUSD     int64
	Cached           bool
	Status           string
	LatencyMS        int64
	CreatedAt        int64
}

type legacyPeriodUsage struct {
	Tokens       int64
	CostMicroUSD int64
}

type tokenPlan struct {
	Status         int
	ExpiredTime    int64
	RemainQuota    int64
	UnlimitedQuota bool
	Group          string
}

type targetUser struct {
	ID       int64
	Username string
}

type migratedToken struct {
	ID       int64
	UserID   int64
	Username string
	Name     string
	Group    string
}

func executeMigration(ctx context.Context, legacyDB, targetDB *sql.DB, apply bool, now time.Time) (migrationSummary, error) {
	if err := checkRequiredTables(ctx, legacyDB, []string{"api_keys", "request_log"}, "legacy Relay schema is incomplete"); err != nil {
		return migrationSummary{}, err
	}
	if err := checkRequiredTables(ctx, targetDB, []string{"users", "tokens", "external_identity_claims", "logs", "options"}, "NewAPI schema is incomplete; start NewAPI once before migration"); err != nil {
		return migrationSummary{}, err
	}
	if err := checkRequiredColumn(ctx, targetDB, "tokens", "legacy_key_hash", "NewAPI legacy token compatibility column is missing; start NewAPI once before migration"); err != nil {
		return migrationSummary{}, err
	}

	legacyTx, err := legacyDB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return migrationSummary{}, safeDatabaseError("cannot open a consistent legacy Relay snapshot", err)
	}
	defer legacyTx.Rollback()

	keys, keyByID, summary, err := loadLegacyKeys(ctx, legacyTx, now.Unix())
	if err != nil {
		return migrationSummary{}, err
	}
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).Unix()
	monthlyUsage, usageRows, err := scanLegacyRequests(ctx, legacyTx, keyByID, monthStart, nil)
	if err != nil {
		return migrationSummary{}, err
	}
	summary.UsageRows = usageRows

	if !apply {
		return summary, nil
	}

	targetTx, err := targetDB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return migrationSummary{}, safeDatabaseError("cannot open the NewAPI migration transaction", err)
	}
	defer targetTx.Rollback()
	if _, err := targetTx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", targetMigrationLock); err != nil {
		return migrationSummary{}, safeDatabaseError("cannot acquire the NewAPI migration lock", err)
	}
	if err := prepareTargetSchema(ctx, targetTx); err != nil {
		return migrationSummary{}, err
	}
	quotaPerUnit, err := loadQuotaPerUnit(ctx, targetTx)
	if err != nil {
		return migrationSummary{}, err
	}

	createdAtBySubject := earliestKeyTimeBySubject(keys, now.Unix())
	users := make(map[string]targetUser, summary.Owners)
	migratedTokens := make(map[string]migratedToken, len(keys))
	desiredQuotaBySubject := make(map[string]int64, summary.Owners)
	for _, key := range keys {
		user, ok := users[key.OwnerSubject]
		if !ok {
			user, err = resolveOrCreateSluiceUser(ctx, targetTx, key.OwnerSubject, createdAtBySubject[key.OwnerSubject])
			if err != nil {
				return migrationSummary{}, err
			}
			users[key.OwnerSubject] = user
		}

		plan, err := planToken(key, monthlyUsage[key.ID], quotaPerUnit, now.Unix())
		if err != nil {
			return migrationSummary{}, err
		}
		tokenID, err := migrateToken(ctx, targetTx, key, user.ID, plan)
		if err != nil {
			return migrationSummary{}, err
		}
		if err := upsertLegacyTokenPolicy(ctx, targetTx, key, tokenID, monthlyUsage[key.ID], now.Unix()); err != nil {
			return migrationSummary{}, err
		}
		migratedTokens[key.ID] = migratedToken{
			ID:       tokenID,
			UserID:   user.ID,
			Username: user.Username,
			Name:     migratedTokenName(key.Name),
			Group:    plan.Group,
		}
		if tokenPlanIsUsable(plan) {
			desiredQuotaBySubject[key.OwnerSubject] = mergeDesiredUserQuota(
				desiredQuotaBySubject[key.OwnerSubject],
				plan,
			)
		}
	}

	for subject, user := range users {
		if err := initializeMigratedUserQuota(ctx, targetTx, subject, user.ID, desiredQuotaBySubject[subject], now.Unix()); err != nil {
			return migrationSummary{}, err
		}
	}

	insertedRows, err := migrateRequestLogs(ctx, legacyTx, targetTx, keyByID, migratedTokens, monthStart)
	if err != nil {
		return migrationSummary{}, err
	}
	if insertedRows != summary.UsageRows {
		return migrationSummary{}, errors.New("legacy usage row count changed during the consistent snapshot")
	}
	if err := targetTx.Commit(); err != nil {
		return migrationSummary{}, safeDatabaseError("cannot commit the NewAPI migration", err)
	}
	return summary, nil
}

func checkRequiredTables(ctx context.Context, db *sql.DB, tables []string, failureMessage string) error {
	for _, table := range tables {
		var present bool
		if err := db.QueryRowContext(ctx, "SELECT to_regclass($1) IS NOT NULL", table).Scan(&present); err != nil {
			return safeDatabaseError(failureMessage, err)
		}
		if !present {
			return errors.New(failureMessage)
		}
	}
	return nil
}

func checkRequiredColumn(ctx context.Context, db *sql.DB, table, column, failureMessage string) error {
	var present bool
	err := db.QueryRowContext(ctx,
		"SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)",
		table,
		column,
	).Scan(&present)
	if err != nil {
		return safeDatabaseError(failureMessage, err)
	}
	if !present {
		return errors.New(failureMessage)
	}
	return nil
}

func loadLegacyKeys(ctx context.Context, tx *sql.Tx, now int64) ([]legacyAPIKey, map[string]legacyAPIKey, migrationSummary, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, name, key_hash, owner_sub, created_at, revoked_at,
		        budget_tokens, budget_usd, group_name, token_quota, expires_at
		   FROM api_keys
		  ORDER BY id`,
	)
	if err != nil {
		return nil, nil, migrationSummary{}, safeDatabaseError("cannot read legacy Relay API keys", err)
	}
	defer rows.Close()

	var keys []legacyAPIKey
	keyByID := make(map[string]legacyAPIKey)
	hashSeen := make(map[string]struct{})
	owners := make(map[string]struct{})
	summary := migrationSummary{}
	for rows.Next() {
		var key legacyAPIKey
		if err := rows.Scan(
			&key.ID,
			&key.Name,
			&key.KeyHash,
			&key.OwnerSubject,
			&key.CreatedAt,
			&key.RevokedAt,
			&key.BudgetTokens,
			&key.BudgetUSD,
			&key.Group,
			&key.TokenQuota,
			&key.ExpiresAt,
		); err != nil {
			return nil, nil, migrationSummary{}, safeDatabaseError("cannot decode a legacy Relay API key", err)
		}
		if err := validateLegacyKey(&key); err != nil {
			return nil, nil, migrationSummary{}, err
		}
		if _, exists := keyByID[key.ID]; exists {
			return nil, nil, migrationSummary{}, errors.New("legacy Relay contains duplicate API key identifiers")
		}
		if _, exists := hashSeen[key.KeyHash]; exists {
			return nil, nil, migrationSummary{}, errors.New("legacy Relay contains duplicate API key hashes")
		}
		keyByID[key.ID] = key
		hashSeen[key.KeyHash] = struct{}{}
		owners[key.OwnerSubject] = struct{}{}
		keys = append(keys, key)
		if key.BudgetTokens > 0 {
			summary.TokenBudgetReview++
		}
		switch {
		case key.RevokedAt > 0:
			summary.RevokedKeys++
		case key.ExpiresAt > 0 && key.ExpiresAt <= now:
			summary.ExpiredKeys++
		default:
			summary.ActiveKeys++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, migrationSummary{}, safeDatabaseError("cannot finish reading legacy Relay API keys", err)
	}
	summary.Owners = len(owners)
	summary.Keys = len(keys)
	return keys, keyByID, summary, nil
}

func validateLegacyKey(key *legacyAPIKey) error {
	if key.ID == "" {
		return errors.New("legacy Relay contains an API key without an identifier")
	}
	if key.OwnerSubject == "" || strings.TrimSpace(key.OwnerSubject) != key.OwnerSubject || len(key.OwnerSubject) > 128 || !utf8.ValidString(key.OwnerSubject) {
		return errors.New("legacy Relay contains an invalid owner subject")
	}
	decodedHash, err := hex.DecodeString(strings.ToLower(key.KeyHash))
	if err != nil || len(decodedHash) != sha256.Size {
		return errors.New("legacy Relay contains an invalid API key hash")
	}
	key.KeyHash = hex.EncodeToString(decodedHash)
	if key.CreatedAt < 0 || key.RevokedAt < 0 || key.ExpiresAt < 0 {
		return errors.New("legacy Relay contains an invalid API key timestamp")
	}
	if key.BudgetTokens < 0 || key.TokenQuota < -1 {
		return errors.New("legacy Relay contains an invalid API key budget")
	}
	if key.BudgetUSD < 0 || math.IsNaN(key.BudgetUSD) || math.IsInf(key.BudgetUSD, 0) || key.BudgetUSD > float64(math.MaxInt64)/1_000_000 {
		return errors.New("legacy Relay contains an invalid API key USD budget")
	}
	if len(key.Group) > 64 || !utf8.ValidString(key.Group) {
		return errors.New("legacy Relay contains an invalid API key group")
	}
	return nil
}

func scanLegacyRequests(
	ctx context.Context,
	tx *sql.Tx,
	keyByID map[string]legacyAPIKey,
	monthStart int64,
	visitor func(legacyRequest, int64) error,
) (map[string]legacyPeriodUsage, int64, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, api_key_id, model, prompt_tokens, completion_tokens, cost_usd,
		        cost_micro, cached, status, latency_ms, created_at
		   FROM request_log
		  ORDER BY created_at, id`,
	)
	if err != nil {
		return nil, 0, safeDatabaseError("cannot read legacy Relay request usage", err)
	}
	defer rows.Close()

	monthlyUsage := make(map[string]legacyPeriodUsage)
	var count int64
	for rows.Next() {
		var request legacyRequest
		if err := rows.Scan(
			&request.ID,
			&request.APIKeyID,
			&request.Model,
			&request.PromptTokens,
			&request.CompletionTokens,
			&request.CostUSD,
			&request.CostMicroUSD,
			&request.Cached,
			&request.Status,
			&request.LatencyMS,
			&request.CreatedAt,
		); err != nil {
			return nil, 0, safeDatabaseError("cannot decode legacy Relay request usage", err)
		}
		if request.ID == "" || request.APIKeyID == "" || request.CreatedAt < 0 || request.PromptTokens < 0 || request.CompletionTokens < 0 || request.LatencyMS < 0 {
			return nil, 0, errors.New("legacy Relay contains an invalid request usage row")
		}
		if _, exists := keyByID[request.APIKeyID]; !exists {
			return nil, 0, errors.New("legacy Relay request usage references a missing API key")
		}
		costMicroUSD, err := canonicalLegacyCostMicroUSD(request.CostMicroUSD, request.CostUSD)
		if err != nil {
			return nil, 0, err
		}
		if request.CreatedAt >= monthStart {
			usage := monthlyUsage[request.APIKeyID]
			usage.Tokens, err = checkedAddInt64(usage.Tokens, request.PromptTokens)
			if err == nil {
				usage.Tokens, err = checkedAddInt64(usage.Tokens, request.CompletionTokens)
			}
			if err == nil {
				usage.CostMicroUSD, err = checkedAddInt64(usage.CostMicroUSD, costMicroUSD)
			}
			if err != nil {
				return nil, 0, errors.New("legacy Relay monthly usage exceeds the supported range")
			}
			monthlyUsage[request.APIKeyID] = usage
		}
		if visitor != nil {
			if err := visitor(request, costMicroUSD); err != nil {
				return nil, 0, err
			}
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return nil, 0, safeDatabaseError("cannot finish reading legacy Relay request usage", err)
	}
	return monthlyUsage, count, nil
}

func canonicalLegacyCostMicroUSD(costMicroUSD int64, costUSD float64) (int64, error) {
	if costMicroUSD < 0 || costUSD < 0 || math.IsNaN(costUSD) || math.IsInf(costUSD, 0) {
		return 0, errors.New("legacy Relay contains a negative or invalid request cost")
	}
	if costMicroUSD > 0 {
		return costMicroUSD, nil
	}
	converted := math.Round(costUSD * 1_000_000)
	if math.IsInf(converted, 0) || converted > float64(math.MaxInt64) {
		return 0, errors.New("legacy Relay request cost exceeds the supported range")
	}
	return int64(converted), nil
}

func checkedAddInt64(left, right int64) (int64, error) {
	if right > 0 && left > math.MaxInt64-right {
		return 0, errors.New("integer overflow")
	}
	if right < 0 && left < math.MinInt64-right {
		return 0, errors.New("integer underflow")
	}
	return left + right, nil
}

func prepareTargetSchema(ctx context.Context, tx *sql.Tx) error {
	statements := []string{
		`ALTER TABLE logs ADD COLUMN IF NOT EXISTS legacy_cost_micro_usd BIGINT NULL`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_tokens_legacy_key_hash_unique
			ON tokens (legacy_key_hash) WHERE legacy_key_hash IS NOT NULL`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_logs_legacy_request_id_unique
			ON logs (request_id) WHERE request_id LIKE 'legacy-relay:%'`,
		`CREATE TABLE IF NOT EXISTS steadholme_legacy_token_policies (
			legacy_key_hash CHAR(64) PRIMARY KEY,
			token_id BIGINT NOT NULL UNIQUE,
			legacy_key_id TEXT NOT NULL,
			owner_subject VARCHAR(128) NOT NULL,
			budget_tokens BIGINT NOT NULL,
			budget_usd_micro BIGINT NOT NULL,
			token_quota_micro BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			revoked_at BIGINT NOT NULL,
			current_month_tokens BIGINT NOT NULL,
			current_month_cost_micro BIGINT NOT NULL,
			migrated_at BIGINT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS steadholme_legacy_user_migrations (
			owner_subject VARCHAR(128) PRIMARY KEY,
			user_id BIGINT NOT NULL UNIQUE,
			initial_quota BIGINT NOT NULL,
			migrated_at BIGINT NOT NULL
		)`,
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return safeDatabaseError("cannot prepare the NewAPI compatibility schema", err)
		}
	}
	return nil
}

func loadQuotaPerUnit(ctx context.Context, tx *sql.Tx) (float64, error) {
	const defaultQuotaPerUnit = 500_000.0
	var value string
	err := tx.QueryRowContext(ctx, `SELECT value FROM options WHERE "key" = 'QuotaPerUnit' LIMIT 1`).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultQuotaPerUnit, nil
	}
	if err != nil {
		return 0, safeDatabaseError("cannot read NewAPI quota configuration", err)
	}
	quotaPerUnit, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if err != nil || quotaPerUnit <= 0 || math.IsNaN(quotaPerUnit) || math.IsInf(quotaPerUnit, 0) {
		return 0, errors.New("NewAPI QuotaPerUnit is invalid")
	}
	return quotaPerUnit, nil
}

func earliestKeyTimeBySubject(keys []legacyAPIKey, fallback int64) map[string]int64 {
	result := make(map[string]int64)
	for _, key := range keys {
		createdAt := key.CreatedAt
		if createdAt == 0 {
			createdAt = fallback
		}
		previous, exists := result[key.OwnerSubject]
		if !exists || createdAt < previous {
			result[key.OwnerSubject] = createdAt
		}
	}
	return result
}

func resolveOrCreateSluiceUser(ctx context.Context, tx *sql.Tx, subject string, createdAt int64) (targetUser, error) {
	expectedUsername := sluiceUsername(subject)
	var user targetUser
	err := tx.QueryRowContext(ctx,
		`SELECT u.id, u.username
		   FROM external_identity_claims c
		   JOIN users u ON u.id = c.user_id
		  WHERE c.provider = 'sluice' AND c.subject = $1`,
		subject,
	).Scan(&user.ID, &user.Username)
	if err == nil {
		if user.Username != expectedUsername {
			return targetUser{}, errors.New("an existing Sluice identity has an incompatible username")
		}
		return user, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return targetUser{}, safeDatabaseError("cannot resolve a NewAPI Sluice identity", err)
	}

	var occupiedUserID int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM users WHERE username = $1`, expectedUsername).Scan(&occupiedUserID)
	if err == nil {
		return targetUser{}, errors.New("the deterministic Sluice username is already occupied without its identity claim")
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return targetUser{}, safeDatabaseError("cannot verify the NewAPI Sluice username", err)
	}

	digest := sha256.Sum256([]byte(subject))
	displayName := truncateRunes(subject, 20)
	affCode := "mig_" + hex.EncodeToString(digest[:8])
	err = tx.QueryRowContext(ctx,
		`INSERT INTO users
			(username, password, display_name, role, status, email, quota, used_quota,
			 request_count, "group", aff_code, aff_count, aff_quota, aff_history,
			 inviter_id, setting, remark, created_at, last_login_at, auth_version)
		 VALUES ($1, '', $2, 1, 1, '', 0, 0, 0, 'default', $3, 0, 0, 0, 0, '{}', '', $4, 0, 1)
		 RETURNING id`,
		expectedUsername,
		displayName,
		affCode,
		createdAt,
	).Scan(&user.ID)
	if err != nil {
		return targetUser{}, safeDatabaseError("cannot create a migrated NewAPI Sluice user", err)
	}
	user.Username = expectedUsername
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO external_identity_claims (provider, subject, user_id, created_at)
		 VALUES ('sluice', $1, $2, NOW())`,
		subject,
		user.ID,
	); err != nil {
		return targetUser{}, safeDatabaseError("cannot claim a migrated NewAPI Sluice identity", err)
	}
	return user, nil
}

func sluiceUsername(subject string) string {
	digest := sha256.Sum256([]byte(subject))
	return "sso_" + hex.EncodeToString(digest[:8])
}

func truncateRunes(value string, limit int) string {
	runes := []rune(value)
	if len(runes) > limit {
		runes = runes[:limit]
	}
	return string(runes)
}

func planToken(key legacyAPIKey, usage legacyPeriodUsage, quotaPerUnit float64, now int64) (tokenPlan, error) {
	spendCapMicroUSD := int64(-1)
	if key.TokenQuota >= 0 {
		spendCapMicroUSD = key.TokenQuota
	}
	if key.BudgetUSD > 0 {
		budgetMicroUSD := int64(math.Round(key.BudgetUSD * 1_000_000))
		remainingBudget := budgetMicroUSD - minInt64(usage.CostMicroUSD, budgetMicroUSD)
		if spendCapMicroUSD < 0 || remainingBudget < spendCapMicroUSD {
			spendCapMicroUSD = remainingBudget
		}
	}

	plan := tokenPlan{
		Status:         tokenStatusEnabled,
		ExpiredTime:    key.ExpiresAt,
		UnlimitedQuota: spendCapMicroUSD < 0,
		Group:          key.Group,
	}
	if plan.ExpiredTime == 0 {
		plan.ExpiredTime = -1
	}
	if plan.Group == "" {
		plan.Group = "default"
	}
	if !plan.UnlimitedQuota {
		plan.RemainQuota = microUSDToQuota(spendCapMicroUSD, quotaPerUnit)
	}
	switch {
	case key.RevokedAt > 0:
		plan.Status = tokenStatusDisabled
	case key.ExpiresAt > 0 && key.ExpiresAt <= now:
		plan.Status = tokenStatusExpired
	case !plan.UnlimitedQuota && spendCapMicroUSD == 0:
		plan.Status = tokenStatusExhausted
	}
	return plan, nil
}

func microUSDToQuota(microUSD int64, quotaPerUnit float64) int64 {
	if microUSD <= 0 {
		return 0
	}
	quota := math.Floor(float64(microUSD) * quotaPerUnit / 1_000_000)
	if quota < 1 {
		return 1
	}
	if math.IsInf(quota, 0) || quota >= float64(maxQuota) {
		return maxQuota
	}
	return int64(quota)
}

func minInt64(left, right int64) int64 {
	if left < right {
		return left
	}
	return right
}

func migratedTokenName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "Migrated Relay token"
	}
	return name
}

func migrateToken(ctx context.Context, tx *sql.Tx, key legacyAPIKey, userID int64, plan tokenPlan) (int64, error) {
	var (
		tokenID        int64
		existingUserID int64
		existingStatus int
		existingExpiry int64
		deletedAt      sql.NullTime
	)
	err := tx.QueryRowContext(ctx,
		`SELECT id, user_id, status, expired_time, deleted_at
		   FROM tokens
		  WHERE legacy_key_hash = $1`,
		key.KeyHash,
	).Scan(&tokenID, &existingUserID, &existingStatus, &existingExpiry, &deletedAt)
	if err == nil {
		if existingUserID != userID || deletedAt.Valid {
			return 0, errors.New("an existing NewAPI legacy token has incompatible ownership or deletion state")
		}
		status := existingStatus
		if existingStatus == tokenStatusEnabled && plan.Status != tokenStatusEnabled {
			status = plan.Status
		}
		expiry := mostRestrictiveExpiry(existingExpiry, plan.ExpiredTime)
		if _, err := tx.ExecContext(ctx,
			`UPDATE tokens
			    SET name = $1, status = $2, expired_time = $3, "group" = $4
			  WHERE id = $5`,
			migratedTokenName(key.Name),
			status,
			expiry,
			plan.Group,
			tokenID,
		); err != nil {
			return 0, safeDatabaseError("cannot update a migrated NewAPI token", err)
		}
		return tokenID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, safeDatabaseError("cannot resolve a migrated NewAPI token", err)
	}

	placeholder, err := randomTokenPlaceholder()
	if err != nil {
		return 0, err
	}
	err = tx.QueryRowContext(ctx,
		`INSERT INTO tokens
			(user_id, "key", legacy_key_hash, status, name, created_time, accessed_time,
			 expired_time, remain_quota, unlimited_quota, model_limits_enabled,
			 model_limits, allow_ips, used_quota, "group", cross_group_retry, auto_groups)
		 VALUES ($1, $2, $3, $4, $5, $6, 0, $7, $8, $9, FALSE, '', '', 0, $10, FALSE, '')
		 RETURNING id`,
		userID,
		placeholder,
		key.KeyHash,
		plan.Status,
		migratedTokenName(key.Name),
		key.CreatedAt,
		plan.ExpiredTime,
		plan.RemainQuota,
		plan.UnlimitedQuota,
		plan.Group,
	).Scan(&tokenID)
	if err != nil {
		return 0, safeDatabaseError("cannot create a migrated NewAPI token", err)
	}
	return tokenID, nil
}

func mostRestrictiveExpiry(existing, migrated int64) int64 {
	if existing == -1 {
		return migrated
	}
	if migrated == -1 {
		return existing
	}
	if existing < migrated {
		return existing
	}
	return migrated
}

func randomTokenPlaceholder() (string, error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", errors.New("cannot generate a NewAPI token placeholder")
	}
	// This value is never displayed or logged. It only satisfies NewAPI's
	// non-null plaintext-key column; authentication uses legacy_key_hash.
	return "legacy_" + hex.EncodeToString(secret[:]), nil
}

func upsertLegacyTokenPolicy(ctx context.Context, tx *sql.Tx, key legacyAPIKey, tokenID int64, usage legacyPeriodUsage, migratedAt int64) error {
	budgetMicroUSD := int64(math.Round(key.BudgetUSD * 1_000_000))
	_, err := tx.ExecContext(ctx,
		`INSERT INTO steadholme_legacy_token_policies
			(legacy_key_hash, token_id, legacy_key_id, owner_subject, budget_tokens,
			 budget_usd_micro, token_quota_micro, expires_at, revoked_at,
			 current_month_tokens, current_month_cost_micro, migrated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		 ON CONFLICT (legacy_key_hash) DO UPDATE SET
			token_id = EXCLUDED.token_id,
			legacy_key_id = EXCLUDED.legacy_key_id,
			owner_subject = EXCLUDED.owner_subject,
			budget_tokens = EXCLUDED.budget_tokens,
			budget_usd_micro = EXCLUDED.budget_usd_micro,
			token_quota_micro = EXCLUDED.token_quota_micro,
			expires_at = EXCLUDED.expires_at,
			revoked_at = EXCLUDED.revoked_at,
			current_month_tokens = EXCLUDED.current_month_tokens,
			current_month_cost_micro = EXCLUDED.current_month_cost_micro,
			migrated_at = EXCLUDED.migrated_at`,
		key.KeyHash,
		tokenID,
		key.ID,
		key.OwnerSubject,
		key.BudgetTokens,
		budgetMicroUSD,
		key.TokenQuota,
		key.ExpiresAt,
		key.RevokedAt,
		usage.Tokens,
		usage.CostMicroUSD,
		migratedAt,
	)
	if err != nil {
		return safeDatabaseError("cannot preserve a legacy Relay token policy", err)
	}
	return nil
}

func tokenPlanIsUsable(plan tokenPlan) bool {
	return plan.Status == tokenStatusEnabled
}

func mergeDesiredUserQuota(current int64, plan tokenPlan) int64 {
	if plan.UnlimitedQuota {
		return maxQuota
	}
	if current >= maxQuota-plan.RemainQuota {
		return maxQuota
	}
	return current + plan.RemainQuota
}

func initializeMigratedUserQuota(ctx context.Context, tx *sql.Tx, subject string, userID, desiredQuota, migratedAt int64) error {
	var existingUserID int64
	err := tx.QueryRowContext(ctx,
		`SELECT user_id FROM steadholme_legacy_user_migrations WHERE owner_subject = $1`,
		subject,
	).Scan(&existingUserID)
	if err == nil {
		if existingUserID != userID {
			return errors.New("a migrated Sluice user marker has incompatible ownership")
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return safeDatabaseError("cannot inspect a migrated Sluice user marker", err)
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO steadholme_legacy_user_migrations (owner_subject, user_id, initial_quota, migrated_at)
		 VALUES ($1, $2, $3, $4)`,
		subject,
		userID,
		desiredQuota,
		migratedAt,
	); err != nil {
		return safeDatabaseError("cannot create a migrated Sluice user marker", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET quota = GREATEST(quota, $1) WHERE id = $2`,
		desiredQuota,
		userID,
	); err != nil {
		return safeDatabaseError("cannot initialize migrated NewAPI user quota", err)
	}
	return nil
}

func migrateRequestLogs(
	ctx context.Context,
	legacyTx *sql.Tx,
	targetTx *sql.Tx,
	keyByID map[string]legacyAPIKey,
	migratedTokens map[string]migratedToken,
	monthStart int64,
) (int64, error) {
	statement, err := targetTx.PrepareContext(ctx,
		`INSERT INTO logs
			(user_id, created_at, type, content, username, token_name, model_name,
			 quota, prompt_tokens, completion_tokens, use_time, is_stream, channel_id,
			 token_id, "group", ip, request_id, upstream_request_id, other,
			 legacy_cost_micro_usd)
		 VALUES ($1, $2, $3, '', $4, $5, $6, 0, $7, $8, 0, FALSE, 0, $9,
		         $10, '', $11, '', '{"legacy_relay":true}', $12)
		 ON CONFLICT (request_id) WHERE request_id LIKE 'legacy-relay:%'
		 DO UPDATE SET
			user_id = EXCLUDED.user_id,
			created_at = EXCLUDED.created_at,
			type = EXCLUDED.type,
			username = EXCLUDED.username,
			token_name = EXCLUDED.token_name,
			model_name = EXCLUDED.model_name,
			quota = 0,
			prompt_tokens = EXCLUDED.prompt_tokens,
			completion_tokens = EXCLUDED.completion_tokens,
			token_id = EXCLUDED.token_id,
			"group" = EXCLUDED."group",
			other = EXCLUDED.other,
			legacy_cost_micro_usd = EXCLUDED.legacy_cost_micro_usd`,
	)
	if err != nil {
		return 0, safeDatabaseError("cannot prepare the legacy Relay usage import", err)
	}
	defer statement.Close()

	_, count, err := scanLegacyRequests(ctx, legacyTx, keyByID, monthStart, func(request legacyRequest, costMicroUSD int64) error {
		token, exists := migratedTokens[request.APIKeyID]
		if !exists {
			return errors.New("legacy Relay request usage has no migrated token")
		}
		if _, err := statement.ExecContext(ctx,
			token.UserID,
			request.CreatedAt,
			logTypeConsume,
			token.Username,
			token.Name,
			request.Model,
			request.PromptTokens,
			request.CompletionTokens,
			token.ID,
			token.Group,
			legacyRequestID(request.ID),
			costMicroUSD,
		); err != nil {
			return safeDatabaseError("cannot import legacy Relay request usage", err)
		}
		return nil
	})
	return count, err
}

func legacyRequestID(id string) string {
	digest := sha256.Sum256([]byte("legacy-relay-request\x00" + id))
	return "legacy-relay:" + hex.EncodeToString(digest[:20])
}
