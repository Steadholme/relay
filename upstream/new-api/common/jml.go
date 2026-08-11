package common

import (
	"fmt"
	"os"
)

const (
	jmlServiceTokenEnv       = "NEWAPI_JML_SERVICE_TOKEN"
	jmlServiceTokenMinLength = 32
	jmlServiceTokenMaxLength = 512
)

// InitJMLServiceSettings loads the optional, dedicated credential for the
// internal JML subject-lifecycle plane. An empty token disables that plane.
// Invalid input never replaces the last validated configuration.
func InitJMLServiceSettings() error {
	token := os.Getenv(jmlServiceTokenEnv)
	if token == "" {
		JMLServiceToken = ""
		return nil
	}
	if len(token) < jmlServiceTokenMinLength || len(token) > jmlServiceTokenMaxLength {
		return fmt.Errorf("%s is invalid", jmlServiceTokenEnv)
	}
	for i := range len(token) {
		if token[i] < 0x21 || token[i] > 0x7e {
			return fmt.Errorf("%s is invalid", jmlServiceTokenEnv)
		}
	}
	JMLServiceToken = token
	return nil
}
