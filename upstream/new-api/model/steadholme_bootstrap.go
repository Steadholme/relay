package model

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"

	"gorm.io/gorm"
)

// BootstrapSteadholmeChannels declaratively creates the internal CPA channel
// and, when configured, a separate embeddings channel. The environment is the
// authority for credentials; no secret is emitted to logs.
func BootstrapSteadholmeChannels() error {
	if err := bootstrapSteadholmeServiceTokens(); err != nil {
		return err
	}
	cpaBaseURL := strings.TrimSpace(os.Getenv("CPA_BASE_URL"))
	if cpaBaseURL != "" {
		if strings.HasSuffix(strings.TrimRight(cpaBaseURL, "/"), "/v1") {
			return errors.New("CPA_BASE_URL must target the CPA origin without /v1")
		}
		if err := upsertSteadholmeChannel(
			"Steadholme CPA",
			cpaBaseURL,
			strings.TrimSpace(os.Getenv("CPA_API_KEY")),
			strings.TrimSpace(os.Getenv("CPA_MODELS")),
			strings.TrimSpace(os.Getenv("CPA_MODEL_MAPPING")),
			"steadholme-cpa",
		); err != nil {
			return err
		}
	}

	embeddingBaseURL := strings.TrimSpace(os.Getenv("RELAY_EMBEDDING_BASE_URL"))
	if embeddingBaseURL != "" {
		if err := upsertSteadholmeChannel(
			"Steadholme Embeddings",
			embeddingBaseURL,
			strings.TrimSpace(os.Getenv("RELAY_EMBEDDING_API_KEY")),
			strings.TrimSpace(os.Getenv("RELAY_EMBEDDING_MODELS")),
			strings.TrimSpace(os.Getenv("RELAY_EMBEDDING_MODEL_MAPPING")),
			"steadholme-embeddings",
		); err != nil {
			return err
		}
	}
	return nil
}

func bootstrapSteadholmeServiceTokens() error {
	raw := strings.TrimSpace(os.Getenv("RELAY_SERVICE_KEYS"))
	if raw == "" {
		return nil
	}
	serviceUser := User{
		Username:    "service_relay",
		DisplayName: "Relay services",
		Role:        common.RoleCommonUser,
		Status:      common.UserStatusEnabled,
		Quota:       2_000_000_000,
		Group:       "default",
	}
	if err := DB.Where("username = ?", serviceUser.Username).FirstOrCreate(&serviceUser).Error; err != nil {
		return err
	}
	if err := DB.Model(&User{}).Where("id = ?", serviceUser.Id).Updates(map[string]interface{}{
		"status": common.UserStatusEnabled,
		"quota":  2_000_000_000,
		"group":  "default",
	}).Error; err != nil {
		return err
	}

	for _, entry := range strings.Split(raw, ",") {
		name, key, ok := strings.Cut(strings.TrimSpace(entry), "=")
		name = strings.TrimSpace(name)
		key = strings.TrimSpace(key)
		if !ok || name == "" || key == "" {
			return errors.New("RELAY_SERVICE_KEYS must contain name=key entries")
		}
		presentedKey := key
		key = strings.TrimPrefix(key, "sk-")
		legacyHash := hex.EncodeToString(common.Sha256Raw([]byte(key)))
		presentedHash := hex.EncodeToString(common.Sha256Raw([]byte(presentedKey)))
		placeholder := "service_" + legacyHash[:32]
		token := Token{
			UserId:         serviceUser.Id,
			Key:            placeholder,
			LegacyKeyHash:  &legacyHash,
			Status:         common.TokenStatusEnabled,
			Name:           name,
			CreatedTime:    common.GetTimestamp(),
			ExpiredTime:    -1,
			UnlimitedQuota: true,
			Group:          "default",
		}
		var existing Token
		err := DB.Where("legacy_key_hash IN (?, ?) OR "+commonKeyCol+" = ? OR "+commonKeyCol+" = ?", legacyHash, presentedHash, placeholder, key).
			First(&existing).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			if err := token.Insert(); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if err := DB.Model(&Token{}).Where("id = ?", existing.Id).Updates(map[string]interface{}{
			"user_id":         serviceUser.Id,
			"key":             placeholder,
			"legacy_key_hash": legacyHash,
			"name":            name,
			"status":          common.TokenStatusEnabled,
			"expired_time":    -1,
			"unlimited_quota": true,
			"group":           "default",
		}).Error; err != nil {
			return err
		}
	}
	return nil
}

func upsertSteadholmeChannel(name, baseURL, key, models, modelMapping, tag string) error {
	if key == "" || models == "" {
		return fmt.Errorf("%s requires a non-empty API key and model list", name)
	}
	parsedURL, err := url.Parse(baseURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" || parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
		return fmt.Errorf("%s has an invalid base URL", name)
	}
	if modelMapping != "" {
		var mapping map[string]string
		if err := common.UnmarshalJsonStr(modelMapping, &mapping); err != nil {
			return fmt.Errorf("%s has invalid model mapping: %w", name, err)
		}
	}

	weight := uint(100)
	priority := int64(0)
	autoBan := 0
	baseURLValue := strings.TrimRight(baseURL, "/")
	mappingValue := modelMapping
	tagValue := tag
	channel := Channel{
		Type:         constant.ChannelTypeOpenAI,
		Key:          key,
		Status:       common.ChannelStatusEnabled,
		Name:         name,
		Weight:       &weight,
		CreatedTime:  common.GetTimestamp(),
		BaseURL:      &baseURLValue,
		Models:       models,
		Group:        "default",
		ModelMapping: &mappingValue,
		Priority:     &priority,
		AutoBan:      &autoBan,
		Tag:          &tagValue,
	}

	var existing Channel
	err = DB.Where("name = ?", name).First(&existing).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return channel.Insert()
	}
	if err != nil {
		return err
	}
	channel.Id = existing.Id
	return channel.Update()
}
