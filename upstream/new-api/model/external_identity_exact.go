package model

import (
	"errors"

	"gorm.io/gorm"
)

// FindExternalIdentityUserIDExact resolves the persisted provider subject
// without trimming or normalizing it. The two database unique indexes on
// ExternalIdentityClaim make the result single-owner.
func FindExternalIdentityUserIDExact(provider, subject string) (int, bool, error) {
	if provider == "" || subject == "" {
		return 0, false, errors.New("external identity lookup is invalid")
	}
	var claim ExternalIdentityClaim
	err := DB.Select("user_id").Where("provider = ? AND subject = ?", provider, subject).Take(&claim).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if claim.UserId <= 0 {
		return 0, false, errors.New("external identity owner is invalid")
	}
	return claim.UserId, true, nil
}
