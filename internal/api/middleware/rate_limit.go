package middleware

import (
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

type RateLimiter struct {
	limiters map[string]*rate.Limiter
	mu       sync.RWMutex
	limit    rate.Limit
	burst    int
	cleanupT *time.Ticker
}

var globalRateLimiter *RateLimiter

func init() {

	globalRateLimiter = &RateLimiter{
		limiters: make(map[string]*rate.Limiter),
		limit:    rate.Limit(10), // 10 requests per second
		burst:    20,
		cleanupT: time.NewTicker(1 * time.Minute),
	}

	// Cleanup goroutine to avoid memory leaks
	go func() {
		for range globalRateLimiter.cleanupT.C {
			globalRateLimiter.cleanup()
		}
	}()
}

// limit: max requests per second (ej: 10)
// burst: maximum tokens allowed in burst (ej: 20)
func RateLimitMiddleware(limit rate.Limit, burst int) gin.HandlerFunc {
	return func(c *gin.Context) {

		ip := c.ClientIP()

		globalRateLimiter.mu.Lock()
		limiter, exists := globalRateLimiter.limiters[ip]

		if !exists {
			// Create a new limiter for new IPs
			limiter = rate.NewLimiter(limit, burst)
			globalRateLimiter.limiters[ip] = limiter
		}
		globalRateLimiter.mu.Unlock()

		// Limit check
		if !limiter.Allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error": "Rate limit exceeded",
				"code":  "RATE_LIMIT_EXCEEDED",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// Limits per user ID, requires authentication
func RateLimitPerUserMiddleware(limit rate.Limit, burst int) gin.HandlerFunc {

	limiters := make(map[string]*rate.Limiter)
	var mu sync.RWMutex

	return func(c *gin.Context) {

		userID := c.GetString("userID")
		if userID == "" {
			c.Next()
			return
		}

		mu.Lock()
		limiter, exists := limiters[userID]
		if !exists {
			// Creates a new rate limiter with for the user if not exists
			limiter = rate.NewLimiter(limit, burst)
			limiters[userID] = limiter
		}
		mu.Unlock()

		// Limit check
		if !limiter.Allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error": "User rate limit exceeded",
				"code":  "USER_RATE_LIMIT_EXCEEDED",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// Delete inactive limiters
func (rl *RateLimiter) cleanup() {

	rl.mu.Lock()
	defer rl.mu.Unlock()

	// Map limit
	const maxLimiters = 10000

	if len(rl.limiters) > maxLimiters {

		// Create a new map and copy 5000 at ramdom
		newLimiters := make(map[string]*rate.Limiter)
		count := 0

		for ip, limiter := range rl.limiters {
			if count >= maxLimiters/2 {
				break
			}
			newLimiters[ip] = limiter
			count++
		}
		rl.limiters = newLimiters
	}
}
