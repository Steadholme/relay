package controller

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/gin-gonic/gin"
)

const jmlSubjectLifecycleMaxBodyBytes = 8 * 1024

func ApplyJMLSubjectLifecycle(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if err != nil || mediaType != "application/json" {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"code": "INVALID_REQUEST"})
		return
	}

	request, err := decodeJMLSubjectLifecycleRequest(http.MaxBytesReader(c.Writer, c.Request.Body, jmlSubjectLifecycleMaxBodyBytes))
	if err != nil || !service.IsValidJMLSubjectLifecycleRequest(request) {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"code": "INVALID_REQUEST"})
		return
	}
	result, err := service.ApplyJMLSubjectLifecycle(request)
	if errors.Is(err, model.ErrSluiceLifecycleConflict) {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{"code": "LIFECYCLE_VERSION_CONFLICT"})
		return
	}
	if err != nil {
		c.Header("Retry-After", "1")
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"code": "LIFECYCLE_STORE_UNAVAILABLE"})
		return
	}
	c.JSON(http.StatusOK, result)
}

func decodeJMLSubjectLifecycleRequest(reader io.Reader) (service.JMLSubjectLifecycleRequest, error) {
	decoder := json.NewDecoder(reader)
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return service.JMLSubjectLifecycleRequest{}, service.ErrJMLLifecycleInvalid
	}
	request := service.JMLSubjectLifecycleRequest{}
	seen := make(map[string]struct{}, 5)
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return service.JMLSubjectLifecycleRequest{}, service.ErrJMLLifecycleInvalid
		}
		name, ok := key.(string)
		if !ok {
			return service.JMLSubjectLifecycleRequest{}, service.ErrJMLLifecycleInvalid
		}
		if _, duplicate := seen[name]; duplicate {
			return service.JMLSubjectLifecycleRequest{}, service.ErrJMLLifecycleInvalid
		}
		seen[name] = struct{}{}
		switch name {
		case "subject":
			err = decoder.Decode(&request.Subject)
		case "state":
			err = decoder.Decode(&request.State)
		case "source_event_id":
			err = decoder.Decode(&request.SourceEventID)
		case "source_version":
			err = decoder.Decode(&request.SourceVersion)
		case "correlation_id":
			err = decoder.Decode(&request.CorrelationID)
		default:
			return service.JMLSubjectLifecycleRequest{}, service.ErrJMLLifecycleInvalid
		}
		if err != nil {
			return service.JMLSubjectLifecycleRequest{}, service.ErrJMLLifecycleInvalid
		}
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') || len(seen) != 5 {
		return service.JMLSubjectLifecycleRequest{}, service.ErrJMLLifecycleInvalid
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return service.JMLSubjectLifecycleRequest{}, service.ErrJMLLifecycleInvalid
	}
	return request, nil
}
