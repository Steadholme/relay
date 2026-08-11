package service

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/QuantumNous/new-api/model"
)

var ErrJMLLifecycleInvalid = errors.New("JML lifecycle request is invalid")

type JMLSubjectLifecycleRequest struct {
	Subject       string
	State         string
	SourceEventID string
	SourceVersion int64
	CorrelationID string
}

type JMLSubjectLifecycleResult struct {
	Subject         string `json:"subject"`
	State           string `json:"state"`
	SourceVersion   int64  `json:"source_version"`
	Replayed        bool   `json:"replayed"`
	UserFound       bool   `json:"user_found"`
	RevokedSessions int64  `json:"revoked_sessions"`
	RevokedTokens   int64  `json:"revoked_tokens"`
}

func validExactJMLText(value string, maxBytes int) bool {
	return value != "" && len(value) <= maxBytes && utf8.ValidString(value) &&
		value == strings.TrimSpace(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func IsValidExactJMLSubject(subject string) bool {
	return validExactJMLText(subject, 128) && !strings.HasPrefix(strings.ToLower(subject), "user:")
}

func IsValidJMLSubjectLifecycleRequest(request JMLSubjectLifecycleRequest) bool {
	if !IsValidExactJMLSubject(request.Subject) ||
		!validExactJMLText(request.SourceEventID, 255) ||
		!validExactJMLText(request.CorrelationID, 255) || request.SourceVersion <= 0 {
		return false
	}
	switch request.State {
	case model.SluiceLifecycleStateActive, model.SluiceLifecycleStateFrozen, model.SluiceLifecycleStateTerminated:
		return true
	default:
		return false
	}
}

func ApplyJMLSubjectLifecycle(request JMLSubjectLifecycleRequest) (JMLSubjectLifecycleResult, error) {
	if !IsValidJMLSubjectLifecycleRequest(request) {
		return JMLSubjectLifecycleResult{}, ErrJMLLifecycleInvalid
	}
	result, err := model.ApplySluiceLifecycleEvent(model.SluiceLifecycleEvent{
		Subject:       request.Subject,
		State:         request.State,
		SourceEventID: request.SourceEventID,
		SourceVersion: request.SourceVersion,
		CorrelationID: request.CorrelationID,
	})
	if err != nil {
		return JMLSubjectLifecycleResult{}, err
	}
	return JMLSubjectLifecycleResult{
		Subject:         result.Subject,
		State:           result.State,
		SourceVersion:   result.SourceVersion,
		Replayed:        result.Replayed,
		UserFound:       result.UserFound,
		RevokedSessions: result.RevokedSessions,
		RevokedTokens:   result.RevokedTokens,
	}, nil
}
