package api

import (
	"github.com/juarseve/pwned-manager-backend/internal/api/handlers"
	"github.com/juarseve/pwned-manager-backend/internal/api/middleware"

	"github.com/gin-gonic/gin"
)

func SetupRouter() *gin.Engine {

	router := gin.Default()

	router.Use(middleware.CorsMiddleware())

	// 10 req/s per IP, burst 20
	router.Use(middleware.RateLimitMiddleware(10, 20))

	authHandler := &handlers.AuthHandler{}
	syncHandler := &handlers.SyncHandler{}

	api := router.Group("/api/v1")
	{

		// ============================================================
		// PUBLIC ENDPOINTS (No authentication required)
		// ============================================================

		// Auth routes

		// POST /api/v1/auth/register - Create a new account with zero-knowledge auth
		api.POST("/auth/register", authHandler.Register)

		// GET /api/v1/auth/salt?email=... - Get salt for Argon2 KDF
		api.GET("/auth/salt", authHandler.GetSalt)

		// POST /api/v1/auth/login - Authenticate with auth_hash
		api.POST("/auth/login", authHandler.Login)

		// Health checks

		// ping-pong
		router.GET("/ping", func(c *gin.Context) {
			c.JSON(200, gin.H{
				"message": "pong",
				"status":  "ok",
			})
		})

		//health-healthy
		router.GET("/health", func(c *gin.Context) {
			c.JSON(200, gin.H{
				"status":  "healthy",
				"version": "1.0.0",
				"service": "pwned-manager-api",
			})
		})

		// ============================================================
		// PROTECTED ENDPOINTS (Authentication required)
		// ============================================================

		protected := api.Group("/vault")
		protected.Use(middleware.AuthMiddleware())

		// Per-user rate limiting: 100 req/sec per authenticated user
		protected.Use(middleware.RateLimitPerUserMiddleware(100, 200))
		{
			// Sync endpoints: bidirectional data synchronization

			// GET /api/v1/vault/sync/pull?since=<timestamp_ms> - Get remote changes
			// Returns: created, updated, deleted items since timestamp
			protected.GET("/sync/pull", syncHandler.Pull)

			// POST /api/v1/vault/sync/push - Send local changes
			// Expects: ChangeSet with created, updated, deleted arrays
			// Returns: conflicts (409) if concurrent edits detected
			protected.POST("/sync/push", syncHandler.Push)
		}
	}

	return router
}
