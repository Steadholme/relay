package model

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func lifecycleEvent(subject, state, eventID string, version int64) SluiceLifecycleEvent {
	return SluiceLifecycleEvent{
		Subject: subject, State: state, SourceEventID: eventID,
		SourceVersion: version, CorrelationID: "corr-" + eventID,
	}
}

func seedSluiceLifecycleUser(t *testing.T, subject string) *User {
	t.Helper()
	user, created, err := ResolveOrCreateSluiceUser(common.GatewayIdentity{
		Subject: subject,
		Email:   subject + "@example.test",
	})
	require.NoError(t, err)
	require.True(t, created)
	return user
}

func seedLifecycleSession(t *testing.T, userID int, sid, method string, authVersion int64) {
	t.Helper()
	now := time.Now().Unix()
	require.NoError(t, CreateUserSession(&UserSession{
		SID: sid, UserID: userID, Version: 1, UserAuthVersion: authVersion,
		Status: UserSessionStatusActive, RefreshHash: sid + "-refresh-hash",
		LoginMethod: method, CreatedAt: now, LastActiveAt: now, ExpiresAt: now + 3_600,
	}))
}

func seedLifecycleToken(t *testing.T, userID int, key string) {
	t.Helper()
	require.NoError(t, (&Token{
		UserId: userID, Key: key, Name: key, Status: common.TokenStatusEnabled,
		CreatedTime: common.GetTimestamp(), ExpiredTime: -1, UnlimitedQuota: true,
	}).Insert())
}

func TestSluiceLifecycleLeaverBeforeJITAndVersionFence(t *testing.T) {
	truncateTables(t)
	const subject = "keystone-leaver-before-jit"

	first, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateTerminated, "evt-1", 1))
	require.NoError(t, err)
	assert.False(t, first.UserFound)
	assert.False(t, first.Replayed)

	_, _, err = ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: subject})
	assert.ErrorIs(t, err, ErrSluiceLifecycleInactive)
	var userCount, claimCount int64
	require.NoError(t, DB.Model(&User{}).Count(&userCount).Error)
	require.NoError(t, DB.Model(&ExternalIdentityClaim{}).Count(&claimCount).Error)
	assert.Zero(t, userCount)
	assert.Zero(t, claimCount)

	replay, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateTerminated, "evt-1", 1))
	require.NoError(t, err)
	assert.True(t, replay.Replayed)
	_, err = ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateFrozen, "evt-conflict", 1))
	assert.ErrorIs(t, err, ErrSluiceLifecycleConflict)

	rehire, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateActive, "evt-2", 2))
	require.NoError(t, err)
	assert.False(t, rehire.UserFound)
	user := seedSluiceLifecycleUser(t, subject)
	assert.Equal(t, common.UserStatusEnabled, user.Status)
}

func TestSluiceLifecycleFreezeRevokesCredentialsAndRehireNeverRevivesThem(t *testing.T) {
	truncateTables(t)
	const subject = "keystone-freeze-rehire"
	user := seedSluiceLifecycleUser(t, subject)
	legacyPAT := "legacy-dashboard-pat"
	require.NoError(t, DB.Model(&User{}).Where("id = ?", user.Id).Update("access_token", legacyPAT).Error)
	seedLifecycleSession(t, user.Id, "session-sso", "sso:sluice", user.AuthVersion)
	seedLifecycleSession(t, user.Id, "session-passkey", "passkey", user.AuthVersion)
	seedLifecycleToken(t, user.Id, "ordinary-token-a")
	seedLifecycleToken(t, user.Id, "ordinary-token-b")

	frozen, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateFrozen, "evt-freeze", 1))
	require.NoError(t, err)
	assert.True(t, frozen.UserFound)
	assert.EqualValues(t, 2, frozen.RevokedSessions)
	assert.EqualValues(t, 2, frozen.RevokedTokens)

	var disabled User
	require.NoError(t, DB.First(&disabled, user.Id).Error)
	assert.Equal(t, common.UserStatusDisabled, disabled.Status)
	assert.EqualValues(t, user.AuthVersion+1, disabled.AuthVersion)
	assert.Nil(t, disabled.AccessToken)
	var lifecycleRow SluiceSubjectLifecycle
	require.NoError(t, DB.First(&lifecycleRow, "subject = ?", subject).Error)
	assert.True(t, lifecycleRow.DisabledByLifecycle)
	var sessions []UserSession
	require.NoError(t, DB.Where("user_id = ?", user.Id).Find(&sessions).Error)
	require.Len(t, sessions, 2)
	for _, session := range sessions {
		assert.Equal(t, UserSessionStatusRevoked, session.Status)
		assert.Equal(t, "jml_lifecycle_frozen", session.RevokedReason)
	}
	var liveTokens, allTokens int64
	require.NoError(t, DB.Model(&Token{}).Where("user_id = ?", user.Id).Count(&liveTokens).Error)
	require.NoError(t, DB.Unscoped().Model(&Token{}).Where("user_id = ?", user.Id).Count(&allTokens).Error)
	assert.Zero(t, liveTokens)
	assert.EqualValues(t, 2, allTokens)

	managed, active, state, err := CheckSluiceUserLifecycle(user.Id)
	require.NoError(t, err)
	assert.True(t, managed)
	assert.False(t, active)
	assert.Equal(t, SluiceLifecycleStateFrozen, state)
	_, _, err = ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: subject})
	assert.ErrorIs(t, err, ErrSluiceLifecycleInactive)

	rehired, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateActive, "evt-rehire", 2))
	require.NoError(t, err)
	assert.True(t, rehired.UserFound)
	assert.Zero(t, rehired.RevokedSessions)
	assert.Zero(t, rehired.RevokedTokens)
	require.NoError(t, DB.First(&disabled, user.Id).Error)
	assert.Equal(t, common.UserStatusEnabled, disabled.Status)
	assert.EqualValues(t, user.AuthVersion+2, disabled.AuthVersion)
	assert.Nil(t, disabled.AccessToken)
	require.NoError(t, DB.First(&lifecycleRow, "subject = ?", subject).Error)
	assert.False(t, lifecycleRow.DisabledByLifecycle)
	resolved, created, err := ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: subject})
	require.NoError(t, err)
	assert.False(t, created)
	assert.Equal(t, user.Id, resolved.Id)
	now := time.Now().Unix()
	require.NoError(t, CreateLoginUserSession(&UserSession{
		SID: "session-after-rehire", UserID: user.Id, Version: 1,
		Status: UserSessionStatusActive, RefreshHash: "session-after-rehire-refresh",
		LoginMethod: "sso:sluice", CreatedAt: now, LastActiveAt: now, ExpiresAt: now + 3_600,
	}, disabled.AuthVersion))

	for _, key := range []string{"ordinary-token-a", "ordinary-token-b"} {
		_, err := GetTokenByKey(key, true)
		assert.ErrorIs(t, err, gorm.ErrRecordNotFound)
	}
	var stillRevoked int64
	require.NoError(t, DB.Model(&UserSession{}).Where("user_id = ? AND status = ?", user.Id, UserSessionStatusRevoked).Count(&stillRevoked).Error)
	assert.EqualValues(t, 2, stillRevoked)

	staleToken := Token{UserId: user.Id, Key: "stale-request-token", Name: "stale", Status: common.TokenStatusEnabled}
	assert.ErrorIs(t, staleToken.InsertWithSluiceLifecycleGuard(user.AuthVersion+1), ErrSluiceLifecycleInactive)
	newToken := Token{UserId: user.Id, Key: "new-rehire-token", Name: "new", Status: common.TokenStatusEnabled}
	require.NoError(t, newToken.InsertWithSluiceLifecycleGuard(disabled.AuthVersion))
}

func TestSluiceLifecycleRehirePreservesPreexistingManualDisable(t *testing.T) {
	truncateTables(t)
	const subject = "keystone-manual-disable-rehire"
	user := seedSluiceLifecycleUser(t, subject)
	legacyPAT := "manual-disabled-dashboard-pat"
	require.NoError(t, DB.Model(&User{}).Where("id = ?", user.Id).Updates(map[string]any{
		"status":       common.UserStatusDisabled,
		"access_token": legacyPAT,
	}).Error)
	seedLifecycleSession(t, user.Id, "manual-disabled-session", "sso:sluice", user.AuthVersion)
	seedLifecycleToken(t, user.Id, "manual-disabled-token")

	_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateFrozen, "evt-manual-freeze", 1))
	require.NoError(t, err)
	var row SluiceSubjectLifecycle
	require.NoError(t, DB.First(&row, "subject = ?", subject).Error)
	assert.False(t, row.DisabledByLifecycle, "JML must not claim provenance for a user that was already disabled")

	_, err = ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateActive, "evt-manual-rehire", 2))
	require.NoError(t, err)
	var persisted User
	require.NoError(t, DB.First(&persisted, user.Id).Error)
	assert.Equal(t, common.UserStatusDisabled, persisted.Status)
	assert.Nil(t, persisted.AccessToken)
	require.NoError(t, DB.First(&row, "subject = ?", subject).Error)
	assert.Equal(t, SluiceLifecycleStateActive, row.State)
	assert.False(t, row.DisabledByLifecycle)

	resolved, created, err := ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: subject})
	require.NoError(t, err, "active lifecycle permits exact existing-user resolution")
	assert.False(t, created)
	assert.Equal(t, user.Id, resolved.Id)
	now := time.Now().Unix()
	err = CreateLoginUserSession(&UserSession{
		SID: "manual-disabled-rehire-session", UserID: user.Id, Version: 1,
		Status: UserSessionStatusActive, RefreshHash: "manual-disabled-rehire-refresh",
		LoginMethod: "sso:sluice", CreatedAt: now, LastActiveAt: now, ExpiresAt: now + 3_600,
	}, persisted.AuthVersion)
	require.ErrorIs(t, err, ErrUserSessionInactive, "manual disable remains an independent login deny")
	_, err = GetTokenByKey("manual-disabled-token", true)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)
	var oldSession UserSession
	require.NoError(t, DB.First(&oldSession, "sid = ?", "manual-disabled-session").Error)
	assert.Equal(t, UserSessionStatusRevoked, oldSession.Status)
}

func TestSluiceLifecycleNeverAdoptsRelayServicePrincipal(t *testing.T) {
	truncateTables(t)
	const subject = "keystone-invalid-service-claim"
	serviceUser := User{
		Username: steadholmeServiceUsername, Password: "unused", Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "service", AuthVersion: 1,
	}
	require.NoError(t, DB.Create(&serviceUser).Error)
	require.NoError(t, DB.Create(&ExternalIdentityClaim{
		Provider: ExternalIdentityProviderSluice, Subject: subject, UserId: serviceUser.Id,
	}).Error)
	seedLifecycleToken(t, serviceUser.Id, "relay-service-key")

	managed, _, _, err := CheckSluiceUserLifecycle(serviceUser.Id)
	require.NoError(t, err)
	assert.False(t, managed, "relay service credentials remain outside browser JML")
	_, err = ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateTerminated, "evt-service", 1))
	require.ErrorIs(t, err, ErrSluiceLifecycleIntegrity)
	_, _, err = ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: subject})
	require.ErrorIs(t, err, ErrSluiceLifecycleIntegrity)

	var persisted User
	require.NoError(t, DB.First(&persisted, serviceUser.Id).Error)
	assert.Equal(t, common.UserStatusEnabled, persisted.Status)
	_, err = GetTokenByKey("relay-service-key", true)
	require.NoError(t, err)
}

func TestSluiceLifecycleCorruptActiveDisableProvenanceFailsClosed(t *testing.T) {
	truncateTables(t)
	const subject = "keystone-corrupt-active-provenance"
	user := seedSluiceLifecycleUser(t, subject)
	require.NoError(t, DB.Model(&SluiceSubjectLifecycle{}).
		Where("subject = ?", subject).
		Update("disabled_by_lifecycle", true).Error)

	_, _, _, err := CheckSluiceUserLifecycle(user.Id)
	require.ErrorIs(t, err, ErrSluiceLifecycleIntegrity)
	_, _, err = ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: subject})
	require.ErrorIs(t, err, ErrSluiceLifecycleIntegrity)
}

func TestSluiceLifecycleGuardsEveryManagedBrowserLoginMethod(t *testing.T) {
	truncateTables(t)
	const subject = "keystone-all-browser-methods"
	user := seedSluiceLifecycleUser(t, subject)
	_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateFrozen, "evt-all-browser-methods", 1))
	require.NoError(t, err)
	var frozen User
	require.NoError(t, DB.First(&frozen, user.Id).Error)
	// Simulate an independent operational drift. Durable lifecycle must remain
	// authoritative even if the denormalized local status is mistakenly opened.
	require.NoError(t, DB.Model(&User{}).Where("id = ?", user.Id).Update("status", common.UserStatusEnabled).Error)
	now := time.Now().Unix()
	for index, method := range []string{"passkey", "password", "oauth:example", "sso:sluice"} {
		session := &UserSession{
			SID: fmt.Sprintf("frozen-browser-session-%d", index), UserID: user.Id, Version: 1,
			Status: UserSessionStatusActive, RefreshHash: fmt.Sprintf("frozen-browser-refresh-%d", index),
			LoginMethod: method, CreatedAt: now, LastActiveAt: now, ExpiresAt: now + 3_600,
		}
		err := CreateLoginUserSession(session, frozen.AuthVersion)
		require.ErrorIs(t, err, ErrSluiceLifecycleInactive, method)
	}
	var sessions int64
	require.NoError(t, DB.Model(&UserSession{}).Where("user_id = ?", user.Id).Count(&sessions).Error)
	require.Zero(t, sessions)
}

func TestSluiceLifecycleActiveCacheFailureKeepsUserFrozen(t *testing.T) {
	truncateTables(t)
	server := useUserCacheMiniRedis(t)
	const subject = "keystone-cache-failure"
	user := seedSluiceLifecycleUser(t, subject)
	seedLifecycleToken(t, user.Id, "cache-failure-token")
	_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateFrozen, "evt-cache-freeze", 1))
	require.NoError(t, err)

	server.Close()
	_, err = ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateActive, "evt-cache-active", 2))
	require.Error(t, err)

	common.RedisEnabled = false
	var row SluiceSubjectLifecycle
	require.NoError(t, DB.First(&row, "subject = ?", subject).Error)
	assert.Equal(t, SluiceLifecycleStateFrozen, row.State)
	assert.EqualValues(t, 1, row.SourceVersion)
	var persisted User
	require.NoError(t, DB.First(&persisted, user.Id).Error)
	assert.Equal(t, common.UserStatusDisabled, persisted.Status)
}

func TestSluiceLifecycleRestrictiveCommitSurvivesCacheFailure(t *testing.T) {
	truncateTables(t)
	server := useUserCacheMiniRedis(t)
	const subject = "keystone-restrictive-cache-failure"
	user := seedSluiceLifecycleUser(t, subject)
	seedLifecycleSession(t, user.Id, "restrictive-cache-session", "sso:sluice", user.AuthVersion)
	server.Close()

	_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateTerminated, "evt-cache-terminate", 1))
	require.Error(t, err, "cache failure is surfaced so the source retries")
	common.RedisEnabled = false

	var row SluiceSubjectLifecycle
	require.NoError(t, DB.First(&row, "subject = ?", subject).Error)
	assert.Equal(t, SluiceLifecycleStateTerminated, row.State)
	var persisted User
	require.NoError(t, DB.First(&persisted, user.Id).Error)
	assert.Equal(t, common.UserStatusDisabled, persisted.Status)
	var session UserSession
	require.NoError(t, DB.First(&session, "sid = ?", "restrictive-cache-session").Error)
	assert.Equal(t, UserSessionStatusRevoked, session.Status)

	_, _, err = ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: subject})
	assert.True(t, errors.Is(err, ErrSluiceLifecycleInactive))
	replay, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateTerminated, "evt-cache-terminate", 1))
	require.NoError(t, err)
	assert.True(t, replay.Replayed)
	assert.EqualValues(t, 1, replay.RevokedSessions)
}

func TestSluiceLifecycleSerializesConcurrentLeaverAndJITOnSQLite(t *testing.T) {
	truncateTables(t)
	const subject = "keystone-concurrent-leaver-jit"
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	jitResult := make(chan error, 1)
	lifecycleResult := make(chan error, 1)
	go func() {
		defer wg.Done()
		<-start
		_, _, err := ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: subject})
		jitResult <- err
	}()
	go func() {
		defer wg.Done()
		<-start
		_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateTerminated, "evt-concurrent-leaver", 1))
		lifecycleResult <- err
	}()
	close(start)
	wg.Wait()

	require.NoError(t, <-lifecycleResult)
	jitErr := <-jitResult
	if jitErr != nil {
		require.ErrorIs(t, jitErr, ErrSluiceLifecycleInactive)
	}
	var row SluiceSubjectLifecycle
	require.NoError(t, DB.First(&row, "subject = ?", subject).Error)
	require.Equal(t, SluiceLifecycleStateTerminated, row.State)
	require.EqualValues(t, 1, row.SourceVersion)
	var enabledUsers int64
	require.NoError(t, DB.Model(&User{}).Where("status = ?", common.UserStatusEnabled).Count(&enabledUsers).Error)
	require.Zero(t, enabledUsers, "JIT may finish first, but the later leaver transaction must disable it")
	_, _, err := ResolveOrCreateSluiceUser(common.GatewayIdentity{Subject: subject})
	require.ErrorIs(t, err, ErrSluiceLifecycleInactive)
}

func TestSluiceLifecycleSerializesConcurrentManualDisableAndRehireOnSQLite(t *testing.T) {
	truncateTables(t)
	const subject = "keystone-concurrent-manual-disable-rehire"
	user := seedSluiceLifecycleUser(t, subject)
	_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateFrozen, "evt-concurrent-manual-freeze", 1))
	require.NoError(t, err)

	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, operation := range []func() error{
		func() error {
			target := User{Id: user.Id}
			return DisableUserWithManualOwnership(&target)
		},
		func() error {
			_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateActive, "evt-concurrent-manual-active", 2))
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

	var persisted User
	require.NoError(t, DB.First(&persisted, user.Id).Error)
	require.Equal(t, common.UserStatusDisabled, persisted.Status)
	var row SluiceSubjectLifecycle
	require.NoError(t, DB.First(&row, "subject = ?", subject).Error)
	require.Equal(t, SluiceLifecycleStateActive, row.State)
	require.False(t, row.DisabledByLifecycle)
}

func TestSluiceLifecycleSerializesConcurrentFreezeAndCredentialCreationOnSQLite(t *testing.T) {
	truncateTables(t)
	const subject = "keystone-concurrent-freeze-credentials"
	user := seedSluiceLifecycleUser(t, subject)
	now := time.Now().Unix()
	token := &Token{
		UserId: user.Id, Key: "concurrent-token", Name: "concurrent token",
		Status: common.TokenStatusEnabled, CreatedTime: now, ExpiredTime: -1, UnlimitedQuota: true,
	}
	session := &UserSession{
		SID: "concurrent-session", UserID: user.Id, Version: 1,
		Status: UserSessionStatusActive, RefreshHash: "concurrent-refresh-hash",
		LoginMethod: "sso:sluice", CreatedAt: now, LastActiveAt: now, ExpiresAt: now + 3_600,
	}

	type operationResult struct {
		name string
		err  error
	}
	start := make(chan struct{})
	results := make(chan operationResult, 4)
	var wg sync.WaitGroup
	for name, operation := range map[string]func() error{
		"freeze": func() error {
			_, err := ApplySluiceLifecycleEvent(lifecycleEvent(subject, SluiceLifecycleStateFrozen, "evt-concurrent-freeze", 1))
			return err
		},
		"token": func() error {
			return token.InsertWithSluiceLifecycleGuard(user.AuthVersion)
		},
		"session": func() error {
			return CreateLoginUserSession(session, user.AuthVersion)
		},
		"pat": func() error {
			return SetUserAccessTokenWithSluiceLifecycleGuard(user.Id, "concurrent-dashboard-pat", user.AuthVersion)
		},
	} {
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
