package model

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func postgresLifecycleTestDSN(rawDSN, schemaName string) string {
	if parsed, err := url.Parse(rawDSN); err == nil && parsed.Scheme != "" {
		query := parsed.Query()
		query.Set("search_path", schemaName)
		parsed.RawQuery = query.Encode()
		return parsed.String()
	}
	return strings.TrimSpace(rawDSN) + " search_path=" + schemaName
}

func setupPostgresLifecycleTest(t *testing.T) {
	t.Helper()
	rawDSN := strings.TrimSpace(os.Getenv("TEST_POSTGRES_DSN"))
	if rawDSN == "" {
		t.Skip("set TEST_POSTGRES_DSN to run PostgreSQL lifecycle serialization tests")
	}
	admin, err := gorm.Open(postgres.New(postgres.Config{DSN: rawDSN, PreferSimpleProtocol: true}), &gorm.Config{})
	require.NoError(t, err)
	adminSQL, err := admin.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = adminSQL.Close() })
	schemaName := fmt.Sprintf("newapi_jml_%d", time.Now().UnixNano())
	require.NoError(t, admin.Exec(fmt.Sprintf(`CREATE SCHEMA "%s"`, schemaName)).Error)
	t.Cleanup(func() {
		_ = admin.Exec(fmt.Sprintf(`DROP SCHEMA IF EXISTS "%s" CASCADE`, schemaName)).Error
	})

	db, err := gorm.Open(postgres.New(postgres.Config{
		DSN:                  postgresLifecycleTestDSN(rawDSN, schemaName),
		PreferSimpleProtocol: true,
	}), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(8)
	previousDB := DB
	previousMainType := common.MainDatabaseType()
	previousLogType := common.LogDatabaseType()
	previousRedis := common.RedisEnabled
	DB = db
	common.SetDatabaseTypes(common.DatabaseTypePostgreSQL, previousLogType)
	common.RedisEnabled = false
	initCol()
	t.Cleanup(func() {
		DB = previousDB
		common.SetDatabaseTypes(previousMainType, previousLogType)
		common.RedisEnabled = previousRedis
		initCol()
		_ = sqlDB.Close()
	})

	var currentSchema string
	require.NoError(t, db.Raw("SELECT current_schema()").Scan(&currentSchema).Error)
	require.Equal(t, schemaName, currentSchema)
	require.NoError(t, db.AutoMigrate(
		&User{},
		&ExternalIdentityClaim{},
		&SluiceSubjectLifecycle{},
		&UserSession{},
		&Token{},
	))
}

func TestSluiceLifecycleSerializesConcurrentFreezeAndCredentialCreationPostgres(t *testing.T) {
	setupPostgresLifecycleTest(t)
	const subject = "keystone-postgres-concurrent-freeze"
	user := User{
		Username: "postgres-jml-user", Password: "unused", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1,
	}
	require.NoError(t, DB.Create(&user).Error)
	require.NoError(t, DB.Create(&ExternalIdentityClaim{
		Provider: ExternalIdentityProviderSluice, Subject: subject, UserId: user.Id,
	}).Error)
	userID := user.Id
	require.NoError(t, DB.Create(&SluiceSubjectLifecycle{
		Subject: subject, State: SluiceLifecycleStateActive, UserID: &userID,
	}).Error)

	now := time.Now().Unix()
	token := &Token{
		UserId: user.Id, Key: "postgres-concurrent-token", Name: "postgres concurrent token",
		Status: common.TokenStatusEnabled, CreatedTime: now, ExpiredTime: -1, UnlimitedQuota: true,
	}
	session := &UserSession{
		SID: "postgres-concurrent-session", UserID: user.Id, Version: 1,
		Status: UserSessionStatusActive, RefreshHash: "postgres-concurrent-refresh",
		LoginMethod: "sso:sluice", CreatedAt: now, LastActiveAt: now, ExpiresAt: now + 3_600,
	}
	type operationResult struct {
		name string
		err  error
	}
	start := make(chan struct{})
	results := make(chan operationResult, 4)
	operations := map[string]func() error{
		"freeze": func() error {
			_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateFrozen, "evt-postgres-freeze", 1))
			return err
		},
		"token": func() error {
			return token.InsertWithSluiceLifecycleGuard(user.AuthVersion)
		},
		"session": func() error {
			return CreateLoginUserSession(session, user.AuthVersion)
		},
		"pat": func() error {
			return SetUserAccessTokenWithSluiceLifecycleGuard(user.Id, "postgres-concurrent-pat", user.AuthVersion)
		},
	}
	var wg sync.WaitGroup
	for name, operation := range operations {
		wg.Add(1)
		go func(name string, operation func() error) {
			defer wg.Done()
			<-start
			results <- operationResult{name: name, err: operation()}
		}(name, operation)
	}
	close(start)
	wg.Wait()
	close(results)
	for result := range results {
		if result.name == "freeze" {
			require.NoError(t, result.err)
			continue
		}
		if result.err != nil {
			require.True(t,
				errors.Is(result.err, ErrSluiceLifecycleInactive) || errors.Is(result.err, ErrUserSessionInactive),
				"unexpected %s creation error: %v", result.name, result.err,
			)
		}
	}

	var row SluiceSubjectLifecycle
	require.NoError(t, DB.First(&row, "subject = ?", subject).Error)
	require.Equal(t, SluiceLifecycleStateFrozen, row.State)
	var persisted User
	require.NoError(t, DB.First(&persisted, user.Id).Error)
	require.Equal(t, common.UserStatusDisabled, persisted.Status)
	require.Nil(t, persisted.AccessToken)
	var activeSessions, liveTokens int64
	require.NoError(t, DB.Model(&UserSession{}).Where("user_id = ? AND status = ?", user.Id, UserSessionStatusActive).Count(&activeSessions).Error)
	require.NoError(t, DB.Model(&Token{}).Where("user_id = ?", user.Id).Count(&liveTokens).Error)
	require.Zero(t, activeSessions)
	require.Zero(t, liveTokens)
}

func seedPostgresManualDisableLifecycleUser(t *testing.T, subject string) User {
	t.Helper()
	user := User{
		Username: subject, Password: "unused", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", AuthVersion: 1,
	}
	require.NoError(t, DB.Create(&user).Error)
	require.NoError(t, DB.Create(&ExternalIdentityClaim{
		Provider: ExternalIdentityProviderSluice, Subject: subject, UserId: user.Id,
	}).Error)
	_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateFrozen, "evt-"+subject+"-freeze", 1))
	require.NoError(t, err)
	return user
}

func assertManualDisableSurvivesRehire(t *testing.T, subject string, userID int) {
	t.Helper()
	var persisted User
	require.NoError(t, DB.First(&persisted, userID).Error)
	require.Equal(t, common.UserStatusDisabled, persisted.Status)
	var row SluiceSubjectLifecycle
	require.NoError(t, DB.First(&row, "subject = ?", subject).Error)
	require.Equal(t, SluiceLifecycleStateActive, row.State)
	require.False(t, row.DisabledByLifecycle)
}

func TestSluiceLifecycleManualDisableOwnershipSurvivesRehirePostgres(t *testing.T) {
	setupPostgresLifecycleTest(t)
	const subject = "postgres-manual-disable-sequence"
	user := seedPostgresManualDisableLifecycleUser(t, subject)
	target := User{Id: user.Id}
	require.NoError(t, DisableUserWithManualOwnership(&target))

	_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateActive, "evt-postgres-manual-sequence-active", 2))
	require.NoError(t, err)
	assertManualDisableSurvivesRehire(t, subject, user.Id)
}

func TestSluiceLifecycleSerializesConcurrentManualDisableAndRehirePostgres(t *testing.T) {
	setupPostgresLifecycleTest(t)
	const subject = "postgres-concurrent-manual-disable-rehire"
	user := seedPostgresManualDisableLifecycleUser(t, subject)

	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, operation := range []func() error{
		func() error {
			target := User{Id: user.Id}
			return DisableUserWithManualOwnership(&target)
		},
		func() error {
			_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateActive, "evt-postgres-concurrent-manual-active", 2))
			return err
		},
	} {
		wg.Add(1)
		go func(operation func() error) {
			defer wg.Done()
			<-start
			results <- operation()
		}(operation)
	}
	close(start)
	wg.Wait()
	close(results)
	for operationErr := range results {
		require.NoError(t, operationErr)
	}
	assertManualDisableSurvivesRehire(t, subject, user.Id)
}
