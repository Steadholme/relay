package model

import (
	"errors"
	"time"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const ssoOnlyCutoverMarker = "SteadholmeSSOOnlyCutoverV1"

// ApplySSOOnlyCutover invalidates pre-SSO dashboard credentials exactly once.
// Relay API tokens are stored in the tokens table and are not touched.
func ApplySSOOnlyCutover() error {
	if !common.SSOOnlyMode {
		return nil
	}
	return DB.Transaction(func(tx *gorm.DB) error {
		var marker Option
		if err := tx.Where("key = ?", ssoOnlyCutoverMarker).First(&marker).Error; err == nil {
			return nil
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}

		now := time.Now().Unix()
		if err := tx.Model(&User{}).Where("1 = 1").Updates(map[string]interface{}{
			"access_token": nil,
			"auth_version": gorm.Expr("auth_version + ?", 1),
		}).Error; err != nil {
			return err
		}
		if err := tx.Model(&UserSession{}).
			Where("status <> ?", UserSessionStatusRevoked).
			Updates(map[string]interface{}{
				"status":         UserSessionStatusRevoked,
				"revoked_at":     now,
				"revoked_reason": "sso_only_cutover",
			}).Error; err != nil {
			return err
		}
		marker = Option{Key: ssoOnlyCutoverMarker, Value: time.Now().UTC().Format(time.RFC3339)}
		return tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&marker).Error
	})
}
