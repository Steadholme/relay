package model

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestIsSluiceManagedUserWithTxUsesOnlyDurableSluiceClaim(t *testing.T) {
	truncateTables(t)

	managed := User{Username: "managed-fence", Password: "password", AffCode: "managed-fence"}
	telegram := User{Username: "telegram-fence", Password: "password", AffCode: "telegram-fence"}
	local := User{Username: "local-fence", Password: "password", AffCode: "local-fence"}
	require.NoError(t, DB.Create(&managed).Error)
	require.NoError(t, DB.Create(&telegram).Error)
	require.NoError(t, DB.Create(&local).Error)
	require.NoError(t, DB.Create(&ExternalIdentityClaim{
		Provider: ExternalIdentityProviderSluice,
		Subject:  "user:managed-fence",
		UserId:   managed.Id,
	}).Error)
	require.NoError(t, DB.Create(&ExternalIdentityClaim{
		Provider: ExternalIdentityProviderTelegram,
		Subject:  "telegram-fence",
		UserId:   telegram.Id,
	}).Error)

	require.NoError(t, DB.Transaction(func(tx *gorm.DB) error {
		isManaged, err := IsSluiceManagedUserWithTx(tx, managed.Id)
		require.NoError(t, err)
		require.True(t, isManaged)

		isManaged, err = IsSluiceManagedUserWithTx(tx, telegram.Id)
		require.NoError(t, err)
		require.False(t, isManaged)

		isManaged, err = IsSluiceManagedUserWithTx(tx, local.Id)
		require.NoError(t, err)
		require.False(t, isManaged)
		return nil
	}))
}
