package auth

import (
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func GenerateToken(userID uuid.UUID) (string, error) {

	secret := []byte(os.Getenv("JWT_SECRET"))

	claims := jwt.MapClaims{
		"subject":    userID.String(),
		"expiration": time.Now().Add(time.Hour * 72).Unix(), // valid for 72 hours
		"issued_at":  time.Now().Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)

	return token.SignedString(secret)
}
