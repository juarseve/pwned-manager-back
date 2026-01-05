package models

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/juarseve/pwned-manager-backend/internal/db"

	"github.com/google/uuid"
)

type User struct {
	ID                  uuid.UUID `json:"id"`
	Email               string    `json:"email"`
	AuthHash            string    `json:"-"` // ignores AuthHash
	Salt                string    `json:"salt"`
	PublicKey           string    `json:"public_key"`
	EncryptedPrivateKey string    `json:"encrypted_private_key"`
	Status              string    `json:"status"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

func CreateUser(user *User) error {
	pool := db.GetPool()

	query := `
		INSERT INTO users (email, auth_hash, salt, public_key, encrypted_private_key, status)
		VALUES ($1, $2, $3, $4, $5, 'active')
		RETURNING id, created_at, updated_at`

	err := pool.QueryRow(context.Background(), query,
		user.Email,
		user.AuthHash,
		user.Salt,
		user.PublicKey,
		user.EncryptedPrivateKey,
	).Scan(&user.ID, &user.CreatedAt, &user.UpdatedAt)

	if err != nil {
		return err // Some error happened on user creation
	}

	return nil
}

func FindUserByEmail(email string) (*User, error) {

	pool := db.GetPool()
	var user User

	query := `
		SELECT id, email, auth_hash, salt, public_key, 
		encrypted_private_key, status, created_at, updated_at
		FROM users 
		WHERE email = $1`

	err := pool.QueryRow(context.Background(), query, email).Scan(
		&user.ID,
		&user.Email,
		&user.AuthHash,
		&user.Salt,
		&user.PublicKey,
		&user.EncryptedPrivateKey,
		&user.Status,
		&user.CreatedAt,
		&user.UpdatedAt,
	)

	if err != nil {

		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errors.New("User not found")
		}

		return nil, err
	}

	return &user, nil
}
