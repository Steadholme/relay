package model

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	SluiceLifecycleStateActive     = "active"
	SluiceLifecycleStateFrozen     = "frozen"
	SluiceLifecycleStateTerminated = "terminated"

	steadholmeServiceUsername = "service_relay"
)

var (
	ErrSluiceLifecycleConflict  = errors.New("Sluice lifecycle version conflicts with durable state")
	ErrSluiceLifecycleInactive  = errors.New("Sluice subject lifecycle is not active")
	ErrSluiceLifecycleIntegrity = errors.New("Sluice lifecycle ownership is inconsistent")
)

// SluiceSubjectLifecycle is the durable, version-fenced JML state for one raw
// Keystone subject. A version-zero active row is an internal serialization
// anchor: it lets JIT and a first lifecycle event lock the same row even when
// the event arrives before the NewAPI user exists.
type SluiceSubjectLifecycle struct {
	Subject             string    `json:"subject" gorm:"type:varchar(128);primaryKey"`
	State               string    `json:"state" gorm:"type:varchar(16);not null"`
	SourceEventID       string    `json:"source_event_id" gorm:"type:varchar(255);not null"`
	SourceVersion       int64     `json:"source_version" gorm:"type:bigint;not null;default:0"`
	CorrelationID       string    `json:"correlation_id" gorm:"type:varchar(255);not null"`
	UserID              *int      `json:"user_id,omitempty" gorm:"index"`
	AppliedUserFound    bool      `json:"user_found" gorm:"not null;default:false"`
	RevokedSessions     int64     `json:"revoked_sessions" gorm:"type:bigint;not null;default:0"`
	RevokedTokens       int64     `json:"revoked_tokens" gorm:"type:bigint;not null;default:0"`
	DisabledByLifecycle bool      `json:"-" gorm:"not null;default:false"`
	AppliedAuthVersion  int64     `json:"-" gorm:"type:bigint;not null;default:0"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

func (SluiceSubjectLifecycle) TableName() string {
	return "sluice_subject_lifecycles"
}

type SluiceLifecycleEvent struct {
	Subject       string
	State         string
	SourceEventID string
	SourceVersion int64
	CorrelationID string
}

type SluiceLifecycleApplyResult struct {
	Subject         string
	State           string
	SourceVersion   int64
	Replayed        bool
	UserFound       bool
	RevokedSessions int64
	RevokedTokens   int64
	UserID          int
}

func isSluiceLifecycleState(state string) bool {
	switch state {
	case SluiceLifecycleStateActive, SluiceLifecycleStateFrozen, SluiceLifecycleStateTerminated:
		return true
	default:
		return false
	}
}

func sluiceLifecycleAllowsAccess(row *SluiceSubjectLifecycle) bool {
	return row != nil && row.State == SluiceLifecycleStateActive
}

func ensureLockedSluiceLifecycleWithTx(tx *gorm.DB, subject string) (*SluiceSubjectLifecycle, error) {
	if tx == nil || subject == "" {
		return nil, ErrSluiceLifecycleIntegrity
	}
	anchor := SluiceSubjectLifecycle{
		Subject: subject,
		State:   SluiceLifecycleStateActive,
	}
	if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&anchor).Error; err != nil {
		return nil, err
	}
	var row SluiceSubjectLifecycle
	if err := lockForUpdate(tx).Where("subject = ?", subject).Take(&row).Error; err != nil {
		return nil, err
	}
	if !isSluiceLifecycleState(row.State) || row.SourceVersion < 0 ||
		(row.State == SluiceLifecycleStateActive && row.DisabledByLifecycle) {
		return nil, ErrSluiceLifecycleIntegrity
	}
	return &row, nil
}

func preliminarySluiceSubjectForUserWithTx(tx *gorm.DB, userID int) (string, bool, error) {
	if tx == nil || userID <= 0 {
		return "", false, ErrSluiceLifecycleIntegrity
	}
	var claim ExternalIdentityClaim
	err := tx.Select("subject").Where(
		"provider = ? AND user_id = ?",
		ExternalIdentityProviderSluice,
		userID,
	).Take(&claim).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if claim.Subject == "" {
		return "", false, ErrSluiceLifecycleIntegrity
	}
	return claim.Subject, true, nil
}

// lockSluiceLifecycleForUserWithTx deliberately reads the claim without a
// lock first, then locks lifecycle -> claim. Lifecycle apply and all managed
// credential creation use the same final lock order, avoiding a claim/subject
// deadlock while still detecting a concurrent ownership change.
func lockSluiceLifecycleForUserWithTx(tx *gorm.DB, userID int) (*SluiceSubjectLifecycle, bool, error) {
	subject, managed, err := preliminarySluiceSubjectForUserWithTx(tx, userID)
	if err != nil || !managed {
		return nil, managed, err
	}
	row, err := ensureLockedSluiceLifecycleWithTx(tx, subject)
	if err != nil {
		return nil, true, err
	}
	var claim ExternalIdentityClaim
	if err := lockForUpdate(tx).Select("subject", "user_id").Where(
		"provider = ? AND subject = ?",
		ExternalIdentityProviderSluice,
		subject,
	).Take(&claim).Error; err != nil {
		return nil, true, err
	}
	if claim.UserId != userID || claim.Subject != subject {
		return nil, true, ErrSluiceLifecycleIntegrity
	}
	var owner User
	if err := lockForUpdate(tx).Select("id", "username").Where("id = ?", userID).Take(&owner).Error; err != nil {
		return nil, true, err
	}
	if owner.Username == steadholmeServiceUsername {
		// RELAY_SERVICE_KEYS belong to a dedicated local service principal and
		// remain outside browser-identity lifecycle, even if a bad claim row is
		// introduced operationally.
		return nil, false, nil
	}
	if row.UserID != nil && *row.UserID != userID {
		return nil, true, ErrSluiceLifecycleIntegrity
	}
	if row.UserID == nil {
		if err := tx.Model(&SluiceSubjectLifecycle{}).Where("subject = ?", subject).Update("user_id", userID).Error; err != nil {
			return nil, true, err
		}
		row.UserID = &userID
	}
	return row, true, nil
}

// CheckSluiceUserLifecycle is the durable request-time guard. It never trusts
// Redis. A missing Sluice claim means the user is unmanaged; a managed user
// receives a durable version-zero anchor before the state is evaluated.
func CheckSluiceUserLifecycle(userID int) (managed bool, active bool, state string, err error) {
	err = DB.Transaction(func(tx *gorm.DB) error {
		row, isManaged, lockErr := lockSluiceLifecycleForUserWithTx(tx, userID)
		managed = isManaged
		if lockErr != nil || !isManaged {
			return lockErr
		}
		state = row.State
		active = sluiceLifecycleAllowsAccess(row)
		return nil
	})
	return managed, active, state, err
}

func nextLifecycleAuthVersion(current int64) (int64, error) {
	if current < 1 {
		current = 1
	}
	if current == math.MaxInt64 {
		return 0, ErrSluiceLifecycleIntegrity
	}
	return current + 1, nil
}

// DisableUserWithManualOwnership records an administrator's disable as the
// authoritative reason the account remains disabled. Managed users take the
// same lifecycle -> claim -> user locks as JML before the user status and
// lifecycle provenance are changed atomically. Clearing lifecycle provenance
// is required even when the user was already disabled by a prior JML event;
// otherwise a later active event could incorrectly undo the administrator's
// decision.
func DisableUserWithManualOwnership(user *User) error {
	if user == nil || user.Id <= 0 {
		return ErrSluiceLifecycleIntegrity
	}
	var previousAuthVersion int64
	var authChanged bool
	err := DB.Transaction(func(tx *gorm.DB) error {
		row, managed, err := lockSluiceLifecycleForUserWithTx(tx, user.Id)
		if err != nil {
			return err
		}

		var locked User
		if err := lockForUpdate(tx).Where("id = ?", user.Id).Take(&locked).Error; err != nil {
			return err
		}
		previousAuthVersion = locked.AuthVersion
		if locked.Status != common.UserStatusDisabled {
			nextAuthVersion, err := IncrementUserAuthVersionWithTx(tx, locked.Id)
			if err != nil {
				return err
			}
			result := tx.Model(&User{}).
				Where("id = ? AND auth_version = ?", locked.Id, nextAuthVersion).
				Update("status", common.UserStatusDisabled)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return ErrUserAuthVersionConflict
			}
			locked.AuthVersion = nextAuthVersion
			locked.Status = common.UserStatusDisabled
			authChanged = true
		}

		if managed {
			if row == nil {
				return ErrSluiceLifecycleIntegrity
			}
			if row.DisabledByLifecycle {
				result := tx.Model(&SluiceSubjectLifecycle{}).
					Where(
						"subject = ? AND state = ? AND source_version = ? AND disabled_by_lifecycle = ?",
						row.Subject, row.State, row.SourceVersion, true,
					).
					Update("disabled_by_lifecycle", false)
				if result.Error != nil {
					return result.Error
				}
				if result.RowsAffected != 1 {
					return ErrSluiceLifecycleConflict
				}
			}
		}

		*user = locked
		return nil
	})
	if err != nil {
		return err
	}
	if err := updateUserCache(*user); err != nil {
		return err
	}
	if authChanged && user.AuthVersion > previousAuthVersion {
		_, err := RevokeAllUserSessions(user.Id, "user_security_changed")
		return err
	}
	return nil
}

func updateLockedUserAuthVersionWithTx(tx *gorm.DB, user *User, next int64, status int, clearAccessToken bool) error {
	if tx == nil || user == nil || user.Id <= 0 || next <= user.AuthVersion {
		return ErrSluiceLifecycleIntegrity
	}
	updates := map[string]any{
		"auth_version": next,
		"status":       status,
	}
	if clearAccessToken {
		updates["access_token"] = nil
	}
	result := tx.Model(&User{}).
		Where("id = ? AND auth_version = ?", user.Id, user.AuthVersion).
		Updates(updates)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrUserAuthVersionConflict
	}
	user.AuthVersion = next
	user.Status = status
	if clearAccessToken {
		user.AccessToken = nil
	}
	return nil
}

func collectUserTokensWithTx(tx *gorm.DB, userID int, unscoped bool) ([]Token, error) {
	query := tx
	if unscoped {
		query = query.Unscoped()
	}
	var tokens []Token
	err := lockForUpdate(query).Select("id", "key").Where("user_id = ?", userID).Find(&tokens).Error
	return tokens, err
}

func prepareActiveLifecycleCacheTransition(userID int, nextAuthVersion int64, tokens []Token) error {
	if !common.RedisEnabled {
		return nil
	}
	// Clearing old enabled snapshots is a prerequisite to restoring the user.
	// If any deletion fails, the database transaction remains non-active.
	if err := invalidateTokensCache(tokens); err != nil {
		return err
	}
	if err := invalidateUserCache(userID); err != nil {
		return err
	}
	return SetUserAuthVersionFence(userID, nextAuthVersion)
}

func applyInactiveLifecycleWithTx(tx *gorm.DB, row *SluiceSubjectLifecycle, user *User, state string) (int64, int64, int64, bool, error) {
	if row == nil {
		return 0, 0, 0, false, ErrSluiceLifecycleIntegrity
	}
	disabledByLifecycle := row.DisabledByLifecycle || user.Status == common.UserStatusEnabled
	nextAuthVersion, err := nextLifecycleAuthVersion(user.AuthVersion)
	if err != nil {
		return 0, 0, 0, false, err
	}
	var sessions []UserSession
	if err := lockForUpdate(tx).Where("user_id = ? AND status = ?", user.Id, UserSessionStatusActive).Find(&sessions).Error; err != nil {
		return 0, 0, 0, false, err
	}
	if _, err := collectUserTokensWithTx(tx, user.Id, false); err != nil {
		return 0, 0, 0, false, err
	}
	if err := updateLockedUserAuthVersionWithTx(tx, user, nextAuthVersion, common.UserStatusDisabled, true); err != nil {
		return 0, 0, 0, false, err
	}
	now := time.Now().Unix()
	reason := "jml_lifecycle_" + state
	sessionResult := tx.Model(&UserSession{}).
		Where("user_id = ? AND status = ?", user.Id, UserSessionStatusActive).
		Updates(map[string]any{
			"status":         UserSessionStatusRevoked,
			"revoked_at":     now,
			"revoked_reason": reason,
		})
	if sessionResult.Error != nil {
		return 0, 0, 0, false, sessionResult.Error
	}
	tokenResult := tx.Where("user_id = ?", user.Id).Delete(&Token{})
	if tokenResult.Error != nil {
		return 0, 0, 0, false, tokenResult.Error
	}
	return sessionResult.RowsAffected, tokenResult.RowsAffected, nextAuthVersion, disabledByLifecycle, nil
}

func applyActiveLifecycleWithTx(tx *gorm.DB, row *SluiceSubjectLifecycle, user *User) (int64, error) {
	if !row.DisabledByLifecycle || user.Status == common.UserStatusEnabled {
		return user.AuthVersion, nil
	}
	nextAuthVersion, err := nextLifecycleAuthVersion(user.AuthVersion)
	if err != nil {
		return 0, err
	}
	tokens, err := collectUserTokensWithTx(tx, user.Id, true)
	if err != nil {
		return 0, err
	}
	if err := prepareActiveLifecycleCacheTransition(user.Id, nextAuthVersion, tokens); err != nil {
		return 0, err
	}
	if err := updateLockedUserAuthVersionWithTx(tx, user, nextAuthVersion, common.UserStatusEnabled, false); err != nil {
		return 0, err
	}
	return nextAuthVersion, nil
}

func lifecycleResultFromRow(row *SluiceSubjectLifecycle, replayed bool) SluiceLifecycleApplyResult {
	result := SluiceLifecycleApplyResult{
		Subject:         row.Subject,
		State:           row.State,
		SourceVersion:   row.SourceVersion,
		Replayed:        replayed,
		UserFound:       row.AppliedUserFound,
		RevokedSessions: row.RevokedSessions,
		RevokedTokens:   row.RevokedTokens,
	}
	if row.UserID != nil {
		result.UserID = *row.UserID
	}
	return result
}

// ApplySluiceLifecycleEvent applies one strictly increasing source version.
// The lifecycle row, subject ownership, user status/version, browser Sessions,
// and ordinary API Tokens commit atomically in the database. Cache repair is
// retried on an exact replay; a cache failure is returned after the restrictive
// database state is durable, while an active restore fails before commit if
// old enabled caches cannot first be cleared.
func ApplySluiceLifecycleEvent(event SluiceLifecycleEvent) (SluiceLifecycleApplyResult, error) {
	if event.Subject == "" || !isSluiceLifecycleState(event.State) || event.SourceEventID == "" || event.SourceVersion <= 0 || event.CorrelationID == "" {
		return SluiceLifecycleApplyResult{}, ErrSluiceLifecycleIntegrity
	}
	var result SluiceLifecycleApplyResult
	err := DB.Transaction(func(tx *gorm.DB) error {
		row, err := ensureLockedSluiceLifecycleWithTx(tx, event.Subject)
		if err != nil {
			return err
		}
		if event.SourceVersion < row.SourceVersion {
			return ErrSluiceLifecycleConflict
		}
		if event.SourceVersion == row.SourceVersion {
			if row.SourceVersion == 0 || row.State != event.State || row.SourceEventID != event.SourceEventID || row.CorrelationID != event.CorrelationID {
				return ErrSluiceLifecycleConflict
			}
			result = lifecycleResultFromRow(row, true)
			return nil
		}

		var claim ExternalIdentityClaim
		claimErr := lockForUpdate(tx).Where(
			"provider = ? AND subject = ?",
			ExternalIdentityProviderSluice,
			event.Subject,
		).Take(&claim).Error
		if claimErr != nil && !errors.Is(claimErr, gorm.ErrRecordNotFound) {
			return claimErr
		}
		if row.UserID != nil {
			if errors.Is(claimErr, gorm.ErrRecordNotFound) || *row.UserID != claim.UserId {
				return ErrSluiceLifecycleIntegrity
			}
		}

		var userID *int
		var userFound bool
		var revokedSessions, revokedTokens, appliedAuthVersion int64
		var disabledByLifecycle bool
		if claimErr == nil {
			var user User
			if err := lockForUpdate(tx).Where("id = ?", claim.UserId).Take(&user).Error; err != nil {
				return err
			}
			if user.Username == steadholmeServiceUsername {
				return ErrSluiceLifecycleIntegrity
			}
			userID = &user.Id
			userFound = true
			if event.State == SluiceLifecycleStateActive {
				appliedAuthVersion, err = applyActiveLifecycleWithTx(tx, row, &user)
			} else {
				revokedSessions, revokedTokens, appliedAuthVersion, disabledByLifecycle, err = applyInactiveLifecycleWithTx(tx, row, &user, event.State)
			}
			if err != nil {
				return err
			}
		}

		updates := map[string]any{
			"state":                 event.State,
			"source_event_id":       event.SourceEventID,
			"source_version":        event.SourceVersion,
			"correlation_id":        event.CorrelationID,
			"user_id":               userID,
			"applied_user_found":    userFound,
			"revoked_sessions":      revokedSessions,
			"revoked_tokens":        revokedTokens,
			"disabled_by_lifecycle": disabledByLifecycle,
			"applied_auth_version":  appliedAuthVersion,
		}
		updateResult := tx.Model(&SluiceSubjectLifecycle{}).Where("subject = ? AND source_version = ?", row.Subject, row.SourceVersion).Updates(updates)
		if updateResult.Error != nil {
			return updateResult.Error
		}
		if updateResult.RowsAffected != 1 {
			return ErrSluiceLifecycleConflict
		}
		row.State = event.State
		row.SourceEventID = event.SourceEventID
		row.SourceVersion = event.SourceVersion
		row.CorrelationID = event.CorrelationID
		row.UserID = userID
		row.AppliedUserFound = userFound
		row.RevokedSessions = revokedSessions
		row.RevokedTokens = revokedTokens
		row.DisabledByLifecycle = disabledByLifecycle
		row.AppliedAuthVersion = appliedAuthVersion
		result = lifecycleResultFromRow(row, false)
		return nil
	})
	if err != nil {
		return SluiceLifecycleApplyResult{}, err
	}
	if result.UserID > 0 {
		if err := synchronizeSluiceLifecycleCaches(result.UserID); err != nil {
			return result, fmt.Errorf("synchronize Sluice lifecycle caches: %w", err)
		}
	}
	return result, nil
}

func synchronizeSluiceLifecycleCaches(userID int) error {
	if userID <= 0 || !common.RedisEnabled {
		return nil
	}
	user, err := GetUserById(userID, false)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := publishCommittedUserAuthVersion(userID, user.AuthVersion); err != nil {
		return err
	}
	if err := invalidateUserCache(userID); err != nil {
		return err
	}
	if err := InvalidateUserTokensCache(userID); err != nil {
		return err
	}
	var sessions []UserSession
	if err := DB.Where("user_id = ? AND status <> ? AND expires_at > ?", userID, UserSessionStatusActive, time.Now().Unix()).Find(&sessions).Error; err != nil {
		return err
	}
	for i := range sessions {
		if err := writeUserSessionCache(sessions[i].cacheEntry(), time.Time{}); err != nil {
			return err
		}
	}
	return PublishUserAuthCache(userID)
}

// CreateLoginUserSession serializes every browser Session for a managed user
// against JML. Managedness comes from the durable claim, never the
// caller-provided login method; otherwise passkey/password could bypass a
// frozen tombstone after an operational status drift.
func CreateLoginUserSession(session *UserSession, expectedAuthVersion int64) error {
	if session == nil || session.UserID <= 0 {
		return ErrUserSessionInvalid
	}
	cacheDeadline := userSessionCacheDeadline()
	err := DB.Transaction(func(tx *gorm.DB) error {
		row, managed, err := lockSluiceLifecycleForUserWithTx(tx, session.UserID)
		if err != nil {
			return err
		}
		if (managed && !sluiceLifecycleAllowsAccess(row)) ||
			(session.LoginMethod == "sso:sluice" && !managed) {
			return ErrSluiceLifecycleInactive
		}
		var user User
		if err := lockForUpdate(tx).Select("id", "status", "auth_version").Where("id = ?", session.UserID).Take(&user).Error; err != nil {
			return err
		}
		if user.Status != common.UserStatusEnabled || user.AuthVersion <= 0 || (expectedAuthVersion > 0 && user.AuthVersion != expectedAuthVersion) {
			return ErrUserSessionInactive
		}
		now := time.Now().Unix()
		var activeCount int64
		if err := tx.Model(&UserSession{}).Where("user_id = ? AND status = ? AND expires_at > ?", session.UserID, UserSessionStatusActive, now).Count(&activeCount).Error; err != nil {
			return err
		}
		if activeCount >= int64(common.UserSessionActiveLimit) {
			return ErrUserSessionLimit
		}
		var issuanceCount int64
		if err := tx.Model(&UserSession{}).Where("user_id = ? AND created_at > ?", session.UserID, now-common.UserSessionIssuanceWindowSeconds).Count(&issuanceCount).Error; err != nil {
			return err
		}
		if issuanceCount >= int64(common.UserSessionIssuanceLimit) {
			return ErrUserSessionIssuanceLimit
		}
		session.UserAuthVersion = user.AuthVersion
		return tx.Create(session).Error
	})
	if err != nil {
		return err
	}
	if err := writeUserSessionCache(session.cacheEntry(), cacheDeadline); err != nil {
		if errors.Is(err, errUserSessionCacheObservationStale) {
			return confirmUserSessionActiveSnapshot(session)
		}
		if errors.Is(err, ErrUserSessionInactive) {
			return err
		}
		common.SysLog("failed to populate newly created login session cache: " + err.Error())
	}
	return nil
}

// InsertWithSluiceLifecycleGuard prevents an in-flight pre-freeze dashboard
// request from creating a credential after rehire: lifecycle and the current
// user auth_version are both checked inside the creation transaction.
func (token *Token) InsertWithSluiceLifecycleGuard(expectedAuthVersion int64) error {
	if token == nil || token.UserId <= 0 {
		return ErrSluiceLifecycleIntegrity
	}
	return DB.Transaction(func(tx *gorm.DB) error {
		row, managed, err := lockSluiceLifecycleForUserWithTx(tx, token.UserId)
		if err != nil {
			return err
		}
		if managed && !sluiceLifecycleAllowsAccess(row) {
			return ErrSluiceLifecycleInactive
		}
		if managed {
			var user User
			if err := lockForUpdate(tx).Select("id", "status", "auth_version").Where("id = ?", token.UserId).Take(&user).Error; err != nil {
				return err
			}
			if user.Status != common.UserStatusEnabled || expectedAuthVersion <= 0 || user.AuthVersion != expectedAuthVersion {
				return ErrSluiceLifecycleInactive
			}
		}
		return tx.Create(token).Error
	})
}

func SetUserAccessTokenWithSluiceLifecycleGuard(userID int, accessToken string, expectedAuthVersion int64) error {
	if userID <= 0 || accessToken == "" {
		return ErrSluiceLifecycleIntegrity
	}
	return DB.Transaction(func(tx *gorm.DB) error {
		row, managed, err := lockSluiceLifecycleForUserWithTx(tx, userID)
		if err != nil {
			return err
		}
		if managed && !sluiceLifecycleAllowsAccess(row) {
			return ErrSluiceLifecycleInactive
		}
		var user User
		if err := lockForUpdate(tx).Select("id", "status", "auth_version").Where("id = ?", userID).Take(&user).Error; err != nil {
			return err
		}
		if user.Status != common.UserStatusEnabled || (managed && (expectedAuthVersion <= 0 || user.AuthVersion != expectedAuthVersion)) {
			return ErrSluiceLifecycleInactive
		}
		return tx.Model(&User{}).Where("id = ?", userID).Update("access_token", accessToken).Error
	})
}
