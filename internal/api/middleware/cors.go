package middleware

import (
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
)

func CorsMiddleware() gin.HandlerFunc {

	allowedOriginsStr := os.Getenv("ALLOWED_ORIGINS")

	allowedOrigins := strings.Split(allowedOriginsStr, ",")
	originMap := make(map[string]bool)
	for _, origin := range allowedOrigins {
		originMap[strings.TrimSpace(origin)] = true
	}

	return func(c *gin.Context) {

		origin := c.Request.Header.Get("Origin")

		// Verify if origin is allowed
		if originMap[origin] {
			c.Writer.Header().Set("Access-Control-Allow-Origin", origin)
			c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
		}

		// Opción A: Permisiva total (Recomendada para dev local)
		// c.Writer.Header().Set("Access-Control-Allow-Origin", "*")

		// Allowed headers
		c.Writer.Header().Set(
			"Access-Control-Allow-Headers",
			"Content-Type, Authorization, X-Device-ID, X-Request-ID",
		)

		// Allowed methods
		c.Writer.Header().Set(
			"Access-Control-Allow-Methods",
			"GET, POST, PUT, DELETE, PATCH, OPTIONS",
		)

		// Allowed preflight requests
		c.Writer.Header().Set("Access-Control-Max-Age", "3600")

		// Preflight requests response
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		c.Next()
	}
}
