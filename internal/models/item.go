package models

import (
	"context"
	"fmt"
	"time"

	"github.com/juarseve/pwned-manager-backend/internal/db"

	"github.com/google/uuid"
)

// Represents a vault item synchronized between server and client
type VaultItem struct {
	ID                string     `json:"id"` // front-generated id
	UserID            uuid.UUID  `json:"user_id"`
	ItemType          string     `json:"item_type"`    // 'login', 'card', 'note'
	ServiceName       *string    `json:"service_name"` // This can be null
	Ciphertext        string     `json:"ciphertext"`
	IV                string     `json:"iv"`
	AuthTag           *string    `json:"auth_tag"` // This can be null
	IsBreached        bool       `json:"is_breached"`
	LastCheckDate     *time.Time `json:"last_check_date"` // This can be null
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	DeletedAt         *time.Time `json:"deleted_at"`           // This can be null
	CreatedByDeviceID *uuid.UUID `json:"created_by_device_id"` // This can be null
	UpdatedByDeviceID *uuid.UUID `json:"updated_by_device_id"` // This can be null

}

// Represents a conflict detected on sync
type SyncConflict struct {
	ItemID             string    `json:"item_id"`
	LocalVersion       VaultItem `json:"local_version"`
	RemoteVersion      VaultItem `json:"remote_version"`
	ResolutionStrategy string    `json:"resolution_strategy"` // 'local', 'remote', 'manual'
	LocalUpdatedAt     time.Time `json:"local_updated_at"`
	RemoteUpdatedAt    time.Time `json:"remote_updated_at"`
}

// Get all changes since a specific time
func GetChanges(ctx context.Context, userID uuid.UUID, since int64) ([]VaultItem, error) {

	pool := db.GetPool()

	// ms -> time.Time
	sinceTime := time.UnixMilli(since)

	// Get items modified in any way after "since"
	query := `
		SELECT 
			id, user_id, item_type, service_name, ciphertext, iv, auth_tag,
			is_breached, last_check_date, created_at, updated_at, deleted_at,
			created_by_device_id, updated_by_device_id
		FROM vault_items
		WHERE user_id = $1 AND updated_at > $2
		ORDER BY updated_at DESC`

	rows, err := pool.Query(ctx, query, userID, sinceTime)
	if err != nil {
		return nil, fmt.Errorf("query failed: %w", err)
	}
	defer rows.Close()

	var items []VaultItem
	for rows.Next() {

		var item VaultItem

		err := rows.Scan(
			&item.ID, &item.UserID, &item.ItemType, &item.ServiceName,
			&item.Ciphertext, &item.IV, &item.AuthTag, &item.IsBreached,
			&item.LastCheckDate, &item.CreatedAt, &item.UpdatedAt, &item.DeletedAt,
			&item.CreatedByDeviceID, &item.UpdatedByDeviceID,
		)

		if err != nil {
			return nil, fmt.Errorf("scan failed: %w", err)
		}

		items = append(items, item)
	}

	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}

	return items, nil
}

// Synchronises changes client -> server through a transaction
// - If any change fails, all gets reverted
// - If smth fails during commit, BD is not affected
func PushChanges(ctx context.Context,
	userID uuid.UUID,
	deviceID uuid.UUID,
	created []VaultItem,
	updated []VaultItem,
	deleted []string) ([]SyncConflict, error) {

	pool := db.GetPool()

	// Begin transaction
	tx, err := pool.Begin(ctx)

	if err != nil {
		return nil, fmt.Errorf("transaction begin failed: %w", err)
	}

	defer tx.Rollback(ctx)

	now := time.Now()
	conflicts := []SyncConflict{}

	// 1. Insert new items
	for _, item := range created {

		// Verify items existence for an id
		var count int
		err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM vault_items WHERE id = $1`, item.ID).Scan(&count)
		if err != nil {
			return nil, fmt.Errorf("conflict check failed: %w", err)
		}

		if count > 0 {
			// Conflict: Item already exists
			// Get remote (server) version to report
			var remote VaultItem
			err := tx.QueryRow(ctx, `
				SELECT id, user_id, item_type, service_name, ciphertext, iv, auth_tag,
					   is_breached, last_check_date, created_at, updated_at, deleted_at,
					   created_by_device_id, updated_by_device_id
				FROM vault_items WHERE id = $1`,
				item.ID,
			).Scan(&remote.ID, &remote.UserID, &remote.ItemType, &remote.ServiceName,
				&remote.Ciphertext, &remote.IV, &remote.AuthTag, &remote.IsBreached,
				&remote.LastCheckDate, &remote.CreatedAt, &remote.UpdatedAt, &remote.DeletedAt,
				&remote.CreatedByDeviceID, &remote.UpdatedByDeviceID,
			)
			if err != nil {
				return nil, fmt.Errorf("remote item fetch failed: %w", err)
			}

			conflicts = append(conflicts, SyncConflict{
				ItemID:             item.ID,
				LocalVersion:       item,
				RemoteVersion:      remote,
				ResolutionStrategy: "manual",
				LocalUpdatedAt:     item.UpdatedAt,
				RemoteUpdatedAt:    remote.UpdatedAt,
			})
			continue
		}

		// Insert new item
		_, err = tx.Exec(ctx, `
			INSERT INTO vault_items (
				id, user_id, item_type, service_name, ciphertext, iv, auth_tag,
				is_breached, created_at, updated_at, created_by_device_id, updated_by_device_id
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		`,
			item.ID, userID, item.ItemType, item.ServiceName,
			item.Ciphertext, item.IV, item.AuthTag, item.IsBreached,
			item.CreatedAt, item.UpdatedAt, deviceID, deviceID,
		)

		if err != nil {
			return nil, fmt.Errorf("insert failed: %w", err)
		}
	}

	// 2. Update existing items
	for _, item := range updated {

		// Verify item existence
		var remoteUpdatedAt time.Time
		err := tx.QueryRow(ctx, `SELECT updated_at FROM vault_items WHERE id = $1 AND user_id = $2`, item.ID, userID).
			Scan(&remoteUpdatedAt)

		if err != nil {
			// Item does not exist or does not belongs to current user
			return nil, fmt.Errorf("item not found for update: %s", item.ID)
		}

		if remoteUpdatedAt.After(item.UpdatedAt) {
			// Conflict: Remote item was modified after client modified it
			// Get remote (server) version to report
			var remote VaultItem
			err := tx.QueryRow(ctx, `
				SELECT id, user_id, item_type, service_name, ciphertext, iv, auth_tag,
					   is_breached, last_check_date, created_at, updated_at, deleted_at,
					   created_by_device_id, updated_by_device_id
				FROM vault_items WHERE id = $1`,
				item.ID,
			).Scan(&remote.ID, &remote.UserID, &remote.ItemType, &remote.ServiceName,
				&remote.Ciphertext, &remote.IV, &remote.AuthTag, &remote.IsBreached,
				&remote.LastCheckDate, &remote.CreatedAt, &remote.UpdatedAt, &remote.DeletedAt,
				&remote.CreatedByDeviceID, &remote.UpdatedByDeviceID,
			)
			if err != nil {
				return nil, fmt.Errorf("remote item fetch failed: %w", err)
			}

			conflicts = append(conflicts, SyncConflict{
				ItemID:             item.ID,
				LocalVersion:       item,
				RemoteVersion:      remote,
				ResolutionStrategy: "manual",
				LocalUpdatedAt:     item.UpdatedAt,
				RemoteUpdatedAt:    remote.UpdatedAt,
			})
			continue
		}

		// Update item
		_, err = tx.Exec(ctx, `
			UPDATE vault_items 
			SET item_type = $1, service_name = $2, ciphertext = $3, 
			iv = $4, auth_tag = $5, updated_at = $6, updated_by_device_id = $7
			WHERE id = $8 AND user_id = $9
		`,
			item.ItemType, item.ServiceName, item.Ciphertext, item.IV, item.AuthTag,
			now, deviceID, item.ID, userID,
		)

		if err != nil {
			return nil, fmt.Errorf("update failed: %w", err)
		}

	}

	// 3. Mark items as deleted (soft delete)
	for _, itemID := range deleted {
		_, err := tx.Exec(ctx, `
			UPDATE vault_items 
			SET deleted_at = $1, updated_at = $2, updated_by_device_id = $3
			WHERE id = $4 AND user_id = $5 AND deleted_at IS NULL
		`,
			now, now, deviceID, itemID, userID,
		)
		if err != nil {
			return nil, fmt.Errorf("delete failed: %w", err)
		}
	}

	// Commit changes
	err = tx.Commit(ctx)
	if err != nil {
		return nil, fmt.Errorf("commit failed: %w", err)
	}

	return conflicts, nil

}

// Maks an item as compromised
func UpdateBreach(ctx context.Context, itemID string, isBreached bool) error {

	pool := db.GetPool()

	_, err := pool.Exec(ctx, `
		UPDATE vault_items 
		SET is_breached = $1, last_check_date = NOW()
		WHERE id = $2
	`, isBreached, itemID)

	if err != nil {
		return fmt.Errorf("update breach failed: %w", err)
	}

	return nil
}

// Returns non-deleted item count for an user
func GetUserItemCount(ctx context.Context, userID uuid.UUID) (int, error) {

	pool := db.GetPool()

	var count int
	err := pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM vault_items 
		WHERE user_id = $1 AND deleted_at IS NULL
	`, userID).Scan(&count)

	if err != nil {
		return 0, fmt.Errorf("count query failed: %w", err)
	}

	return count, nil
}
