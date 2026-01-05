package handlers

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/juarseve/pwned-manager-backend/internal/db"
	"github.com/juarseve/pwned-manager-backend/internal/models"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type SyncHandler struct{}

// Front-end wait/send structs
type SyncPushRequest struct {
	Changes   ChangeSet `json:"changes" binding:"required"`
	DeviceID  string    `json:"device_id" binding:"required,min=1"`
	Timestamp int64     `json:"timestamp" binding:"required,gt=0"`
}

type ChangeSet struct {
	Created []models.VaultItem `json:"created"`
	Updated []models.VaultItem `json:"updated"`
	Deleted []string           `json:"deleted"`
}
type SyncPushResponse struct {
	Message   string                `json:"message"`
	ServerTS  int64                 `json:"server_timestamp"`
	Conflicts []models.SyncConflict `json:"conflicts,omitempty"`
}

type SyncPullResponse struct {
	Changes   ChangeSet             `json:"changes"`
	ServerTS  int64                 `json:"server_timestamp"`
	Conflicts []models.SyncConflict `json:"conflicts,omitempty"`
}

// Error handling struct
type AppError struct {
	Code    string                 `json:"code"`
	Message string                 `json:"message"`
	Status  int                    `json:"-"`
	Details map[string]interface{} `json:"details,omitempty"`
}

func (a *AppError) Error() string {
	panic("unimplemented")
}

func (h *SyncHandler) Pull(c *gin.Context) {

	userID := c.MustGet("userID").(uuid.UUID)

	// Get last pull timestamp
	sinceStr := c.DefaultQuery("since", "0")
	since, err := strconv.ParseInt(sinceStr, 10, 64)
	if err != nil {
		since = 0
	}

	// Fetch changes from db
	items, err := models.GetChanges(c.Request.Context(), userID, since)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "failed to fetch changes",
			"code":  "SYNC_FAILED",
		})
		return
	}

	// Clasify items
	created := []models.VaultItem{}
	updated := []models.VaultItem{}
	deleted := []string{}

	for _, item := range items {
		if item.DeletedAt != nil {
			// Deleted item
			deleted = append(deleted, item.ID)
		} else if item.CreatedAt.UnixMilli() > since {
			// Created item after last sync
			created = append(created, item)
		} else {
			// Update item
			updated = append(updated, item)
		}
	}
	// Make response
	c.JSON(http.StatusOK, SyncPullResponse{
		Changes: ChangeSet{
			Created: created,
			Updated: updated,
			Deleted: deleted,
		},
		ServerTS: time.Now().UnixMilli(),
	})
}

func (h *SyncHandler) Push(c *gin.Context) {

	userID := c.MustGet("userID").(uuid.UUID)

	deviceIDHeader := c.GetHeader("X-Device-ID")
	if deviceIDHeader == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "X-Device-ID header required",
			"code":  "MISSING_DEVICE_ID",
		})
		return
	}

	deviceID, err := uuid.Parse(deviceIDHeader)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "invalid device ID format",
			"code":  "INVALID_DEVICE_ID",
		})
		return
	}

	// Ensure device record exists for current device UUID (register device on first use)
	pool := db.GetPool()
	_, _ = pool.Exec(c.Request.Context(), `
		INSERT INTO devices (id, user_id, device_id, created_at)
		VALUES ($1, $2, $3, NOW())
		ON CONFLICT (id) DO NOTHING
	`, deviceID, userID, deviceIDHeader)

	// Parse request
	var req SyncPushRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_REQUEST"})
		return
	}

	// Validate changeset structure
	if err := validateChangeSet(req.Changes); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": err.Error(),
			"code":  "INVALID_CHANGES",
		})
		return
	}

	// Sync changes with db
	conflicts, err := models.PushChanges(
		c.Request.Context(),
		userID,
		deviceID,
		req.Changes.Created,
		req.Changes.Updated,
		req.Changes.Deleted,
	)
	if err != nil {
		// Log internal error for debugging
		fmt.Printf("[Sync] PushChanges failed: %v\n", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":   "sync failed",
			"code":    "SYNC_FAILED",
			"details": err.Error(),
		})
		return
	}

	// Response structure
	response := SyncPushResponse{
		Message:   "Synced",
		ServerTS:  time.Now().UnixMilli(),
		Conflicts: conflicts,
	}

	// If conflicts respond with 409
	if len(conflicts) > 0 {
		c.JSON(http.StatusConflict, response)
		return
	}

	c.JSON(http.StatusOK, response)
}

func validateChangeSet(cs ChangeSet) error {
	const (
		maxItems          = 1000
		maxCiphertextLen  = 100000 // 100KB
		maxServiceNameLen = 255
		maxIVLen          = 64
	)

	// Validate change size
	totalChanges := len(cs.Created) + len(cs.Updated) + len(cs.Deleted)
	if totalChanges > maxItems {
		return &AppError{
			Code:    "TOO_MANY_CHANGES",
			Message: "Too many changes in single sync",
			Status:  http.StatusBadRequest,
		}
	}

	// Validate created items
	for i, item := range cs.Created {
		if err := validateVaultItem(item, maxCiphertextLen, maxServiceNameLen, maxIVLen); err != nil {
			return &AppError{
				Code:    "INVALID_CREATED_ITEM",
				Message: err.Error(),
				Status:  http.StatusBadRequest,
				Details: map[string]interface{}{
					"index": i,
				},
			}
		}
	}

	// Validate updated items
	for i, item := range cs.Updated {
		if err := validateVaultItem(item, maxCiphertextLen, maxServiceNameLen, maxIVLen); err != nil {
			return &AppError{
				Code:    "INVALID_UPDATED_ITEM",
				Message: err.Error(),
				Status:  http.StatusBadRequest,
				Details: map[string]interface{}{
					"index": i,
				},
			}
		}
	}

	return nil
}

func validateVaultItem(item models.VaultItem, maxCT, maxSN, maxIV int) error {
	if item.ID == "" {
		return &AppError{Code: "EMPTY_ID", Message: "Item ID cannot be empty"}
	}

	if len(item.Ciphertext) == 0 || len(item.Ciphertext) > maxCT {
		return &AppError{Code: "INVALID_CIPHERTEXT", Message: "Invalid ciphertext length"}
	}

	if len(item.IV) == 0 || len(item.IV) > maxIV {
		return &AppError{Code: "INVALID_IV", Message: "Invalid IV"}
	}

	if item.ItemType != "login" && item.ItemType != "card" && item.ItemType != "note" {
		return &AppError{Code: "INVALID_ITEM_TYPE", Message: "Invalid item type"}
	}

	if item.ServiceName != nil && len(*item.ServiceName) > maxSN {
		return &AppError{Code: "SERVICE_NAME_TOO_LONG", Message: "Service name exceeds max length"}
	}

	if item.CreatedAt.IsZero() || item.UpdatedAt.IsZero() {
		return &AppError{Code: "MISSING_TIMESTAMPS", Message: "Missing required timestamps"}
	}

	if item.UpdatedAt.Before(item.CreatedAt) {
		return &AppError{Code: "INVALID_TIMESTAMPS", Message: "Updated at cannot be before created at"}
	}

	return nil
}
