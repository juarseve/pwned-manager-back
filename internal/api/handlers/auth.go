package handlers

import (
	"crypto/subtle"
	"net/http"

	"github.com/juarseve/pwned-manager-backend/internal/auth"
	"github.com/juarseve/pwned-manager-backend/internal/models"
	"github.com/juarseve/pwned-manager-backend/internal/validators"

	"github.com/gin-gonic/gin"
)

type AuthHandler struct{}

// Request/Response Data transfer objects
type RegisterRequest struct {
	Email               string `json:"email" binding:"required,email"`
	AuthHash            string `json:"auth_hash" binding:"required"`
	Salt                string `json:"salt" binding:"required"`
	PublicKey           string `json:"public_key" binding:"required"`
	EncryptedPrivateKey string `json:"encrypted_private_key" binding:"required"`
}

type LoginRequest struct {
	Email    string `json:"email" binding:"required,email"`
	AuthHash string `json:"auth_hash" binding:"required"`
}

type AuthResponse struct {
	Token               string `json:"token"`
	UserID              string `json:"user_id"`
	DeviceID            string `json:"device_id"`
	EncryptedPrivateKey string `json:"encrypted_private_key,omitempty"`
}

type SaltResponse struct {
	Salt string `json:"salt"`
}

// POST /api/v1/auth/register
func (h *AuthHandler) Register(c *gin.Context) {
	var req RegisterRequest

	// Parse JSON
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_REQUEST",
		})
		return
	}

	// Validate fields
	if err := validators.ValidateEmail(req.Email); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_EMAIL",
		})
		return
	}

	if err := validators.ValidateAuthHash(req.AuthHash); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_AUTH_HASH",
		})
		return
	}

	if err := validators.ValidateSalt(req.Salt); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_SALT",
		})
		return
	}

	if err := validators.ValidatePublicKey(req.PublicKey); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_PUBLIC_KEY",
		})
		return
	}

	if err := validators.ValidateEncryptedPrivateKey(req.EncryptedPrivateKey); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_ENCRYPTED_PRIVATE_KEY",
		})
		return
	}

	// Verify user non-existence
	_, err := models.FindUserByEmail(req.Email)
	if err == nil {
		// User exists
		c.JSON(http.StatusConflict, gin.H{
			"error": "Email is already registered",
			"code":  "USER_EXISTS",
		})
		return
	}

	// Create user
	user := models.User{
		Email:               req.Email,
		AuthHash:            req.AuthHash,
		Salt:                req.Salt,
		PublicKey:           req.PublicKey,
		EncryptedPrivateKey: req.EncryptedPrivateKey,
	}

	if err := models.CreateUser(&user); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to create user",
			"code":  "INTERNAL_ERROR",
		})
		return
	}

	// Generate token
	token, err := auth.GenerateToken(user.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to generate token",
			"code":  "TOKEN_ERROR",
		})
		return
	}

	// Make response
	c.JSON(http.StatusCreated, AuthResponse{
		Token:  token,
		UserID: user.ID.String(),
	})
}

// GET /api/v1/auth/salt?email=...
func (h *AuthHandler) GetSalt(c *gin.Context) {

	email := c.Query("email")

	if email == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Email required",
			"code":  "MISSING_EMAIL",
		})
		return
	}

	// Validate email
	if err := validators.ValidateEmail(email); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_EMAIL",
		})
		return
	}

	user, err := models.FindUserByEmail(email)
	if err != nil {
		// User not found
		c.JSON(http.StatusNotFound, gin.H{
			"error": "User not found",
			"code":  "USER_NOT_FOUND",
		})
		return
	}

	// Make response
	c.JSON(http.StatusOK, SaltResponse{
		Salt: user.Salt,
	})
}

// POST /api/v1/auth/login
func (h *AuthHandler) Login(c *gin.Context) {
	var req LoginRequest

	// Parse JSON
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_REQUEST",
		})
		return
	}

	// Validate fields
	if err := validators.ValidateEmail(req.Email); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_EMAIL",
		})
		return
	}

	if err := validators.ValidateAuthHash(req.AuthHash); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_AUTH_HASH",
		})
		return
	}

	// Find user
	user, err := models.FindUserByEmail(req.Email)
	if err != nil {
		// Invalid credentials
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid credentials",
			"code":  "INVALID_CREDENTIALS",
		})
		return
	}

	// auth_hash matching
	if subtle.ConstantTimeCompare([]byte(user.AuthHash), []byte(req.AuthHash)) != 1 {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid credentials",
			"code":  "INVALID_CREDENTIALS",
		})
		return
	}

	// Generate token
	token, err := auth.GenerateToken(user.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to generate token",
			"code":  "TOKEN_ERROR",
		})
		return
	}

	// Make response
	c.JSON(http.StatusOK, AuthResponse{
		Token:               token,
		UserID:              user.ID.String(),
		EncryptedPrivateKey: user.EncryptedPrivateKey,
	})
}
