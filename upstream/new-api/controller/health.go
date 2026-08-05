package controller

import (
	"context"
	"net/http"
	"time"

	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
)

func Healthz(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func Readyz(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	mainDB, err := model.DB.DB()
	if err != nil || mainDB.PingContext(ctx) != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready", "dependency": "database"})
		return
	}
	if model.LOG_DB == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready", "dependency": "log_database"})
		return
	}
	logDB, err := model.LOG_DB.DB()
	if err != nil || logDB.PingContext(ctx) != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "not_ready", "dependency": "log_database"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ready"})
}
