package router

import (
	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/controller"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/gin-gonic/gin"
)

func SetInternalRouter(router *gin.Engine) {
	if common.JMLServiceToken == "" {
		return
	}
	internal := router.Group("/internal/v1")
	internal.Use(middleware.RouteTag("internal"), middleware.JMLServiceAuth())
	internal.POST("/jml/subjects/lifecycle", controller.ApplyJMLSubjectLifecycle)
}
