package model

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const ExternalIdentityProviderTelegram = "telegram"
const ExternalIdentityProviderSluice = "sluice"

var ErrExternalIdentityAlreadyClaimed = errors.New("external identity is already claimed")

// ExternalIdentityClaim is the durable ownership record for an identity issued
// by an external provider. The two unique indexes make both the provider
// subject and the user's provider slot single-owner without relying on a
// check-then-update sequence.
type ExternalIdentityClaim struct {
	Id        int64     `json:"id" gorm:"primaryKey"`
	Provider  string    `json:"provider" gorm:"type:varchar(32);not null;uniqueIndex:idx_external_identity_subject,priority:1;uniqueIndex:idx_external_identity_user,priority:1"`
	Subject   string    `json:"subject" gorm:"type:varchar(128);not null;uniqueIndex:idx_external_identity_subject,priority:2"`
	UserId    int       `json:"user_id" gorm:"not null;index;uniqueIndex:idx_external_identity_user,priority:2"`
	CreatedAt time.Time `json:"created_at"`
}

func (ExternalIdentityClaim) TableName() string {
	return "external_identity_claims"
}

// ClaimExternalIdentityWithTx atomically claims a provider subject for one
// user. Repeating the exact mapping is idempotent; every competing subject or
// user is rejected. Ownership is read back instead of trusting RowsAffected,
// whose duplicate-key semantics differ between supported databases.
func ClaimExternalIdentityWithTx(tx *gorm.DB, provider, subject string, userId int) error {
	provider = strings.TrimSpace(provider)
	subject = strings.TrimSpace(subject)
	if tx == nil || provider == "" || subject == "" || userId == 0 {
		return errors.New("external identity claim is invalid")
	}

	claim := ExternalIdentityClaim{Provider: provider, Subject: subject, UserId: userId}
	result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&claim)
	if result.Error != nil {
		return result.Error
	}
	var subjectOwner ExternalIdentityClaim
	if err := tx.Where("provider = ? AND subject = ?", provider, subject).First(&subjectOwner).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrExternalIdentityAlreadyClaimed
		}
		return err
	}
	if subjectOwner.UserId != userId {
		return ErrExternalIdentityAlreadyClaimed
	}

	var userClaim ExternalIdentityClaim
	if err := tx.Where("provider = ? AND user_id = ?", provider, userId).First(&userClaim).Error; err != nil {
		return err
	}
	if userClaim.Subject != subject {
		return ErrExternalIdentityAlreadyClaimed
	}
	return nil
}

func ReleaseExternalIdentityWithTx(tx *gorm.DB, provider string, userId int) error {
	provider = strings.TrimSpace(provider)
	if tx == nil || provider == "" || userId == 0 {
		return errors.New("external identity release is invalid")
	}
	return tx.Where("provider = ? AND user_id = ?", provider, userId).
		Delete(&ExternalIdentityClaim{}).Error
}

func releaseAllExternalIdentitiesWithTx(tx *gorm.DB, userId int) error {
	if tx == nil || userId == 0 {
		return errors.New("external identity release is invalid")
	}
	return tx.Where("user_id = ?", userId).Delete(&ExternalIdentityClaim{}).Error
}

// InitializeExternalIdentityClaims imports legacy Telegram bindings after the
// claim table is migrated. Existing duplicate ownership fails migration rather
// than preserving an ambiguous login identity.
func InitializeExternalIdentityClaims() error {
	var users []User
	if err := DB.Unscoped().Select("id", "telegram_id").
		Where("telegram_id <> ?", "").Find(&users).Error; err != nil {
		return err
	}
	return DB.Transaction(func(tx *gorm.DB) error {
		for _, user := range users {
			if err := ClaimExternalIdentityWithTx(tx, ExternalIdentityProviderTelegram, user.TelegramId, user.Id); err != nil {
				return fmt.Errorf("backfill Telegram identity for user %d: %w", user.Id, err)
			}
		}
		return nil
	})
}

// GetUserByExternalIdentity resolves a durable provider subject to its user.
// Email is intentionally not part of this lookup.
func GetUserByExternalIdentity(provider, subject string) (*User, error) {
	provider = strings.TrimSpace(provider)
	subject = strings.TrimSpace(subject)
	if provider == "" || subject == "" {
		return nil, errors.New("external identity lookup is invalid")
	}
	var claim ExternalIdentityClaim
	if err := DB.Where("provider = ? AND subject = ?", provider, subject).First(&claim).Error; err != nil {
		return nil, err
	}
	return GetUserById(claim.UserId, false)
}

// ResolveOrCreateSluiceUser implements JIT provisioning using the stable
// Sluice subject. The signed email is display metadata only, while the signed
// groups reassert the dashboard role on every authenticated request. Sluice
// never grants the NewAPI Root role.
func ResolveOrCreateSluiceUser(identity common.GatewayIdentity) (*User, bool, error) {
	if identity.Subject == "" {
		return nil, false, errors.New("Sluice subject is empty")
	}
	desiredRole := common.RoleCommonUser
	if identity.IsAdmin() {
		desiredRole = common.RoleAdminUser
	}

	var user User
	created := false
	err := DB.Transaction(func(tx *gorm.DB) error {
		var claim ExternalIdentityClaim
		err := lockForUpdate(tx).
			Where("provider = ? AND subject = ?", ExternalIdentityProviderSluice, identity.Subject).
			First(&claim).Error
		if err == nil {
			if err := tx.First(&user, "id = ?", claim.UserId).Error; err != nil {
				return err
			}
			updates := map[string]interface{}{}
			if user.Role != desiredRole {
				updates["role"] = desiredRole
				user.Role = desiredRole
			}
			displayName := sluiceDisplayName(identity)
			if displayName != "" && user.DisplayName != displayName {
				updates["display_name"] = displayName
				user.DisplayName = displayName
			}
			email := NormalizeEmail(identity.Email)
			if email != "" && user.Email != email {
				if availableErr := ensureEmailAvailableWithTx(tx, email, user.Id); availableErr == nil {
					updates["email"] = email
					user.Email = email
				} else if !errors.Is(availableErr, ErrEmailAlreadyTaken) {
					return availableErr
				}
			}
			if len(updates) > 0 {
				return tx.Model(&User{}).Where("id = ?", user.Id).Updates(updates).Error
			}
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}

		email := NormalizeEmail(identity.Email)
		if email != "" {
			if availableErr := ensureEmailAvailableWithTx(tx, email, 0); errors.Is(availableErr, ErrEmailAlreadyTaken) {
				email = ""
			} else if availableErr != nil {
				return availableErr
			}
		}
		user = User{
			Username:    sluiceUsername(identity.Subject),
			DisplayName: sluiceDisplayName(identity),
			Email:       email,
			Role:        desiredRole,
			Status:      common.UserStatusEnabled,
		}
		if err := user.InsertWithTx(tx, 0); err != nil {
			return err
		}
		if err := ClaimExternalIdentityWithTx(tx, ExternalIdentityProviderSluice, identity.Subject, user.Id); err != nil {
			return err
		}
		created = true
		return nil
	})
	if err != nil {
		// A concurrent first request may have won both unique constraints.
		// Resolve the committed owner before surfacing the transient conflict.
		if existing, lookupErr := GetUserByExternalIdentity(ExternalIdentityProviderSluice, identity.Subject); lookupErr == nil {
			return existing, false, nil
		}
		return nil, false, err
	}
	if created {
		user.FinalizeOAuthUserCreation(0)
	}
	if err := InvalidateUserCache(user.Id); err != nil {
		return nil, created, err
	}
	return &user, created, nil
}

func sluiceUsername(subject string) string {
	digest := hex.EncodeToString(common.Sha256Raw([]byte(subject)))
	return "sso_" + digest[:16]
}

func sluiceDisplayName(identity common.GatewayIdentity) string {
	name := identity.Email
	if local, _, ok := strings.Cut(name, "@"); ok {
		name = local
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = identity.Subject
	}
	runes := []rune(name)
	if len(runes) > 20 {
		runes = runes[:20]
	}
	return string(runes)
}
