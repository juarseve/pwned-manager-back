package validators

import (
	"fmt"
	"regexp"
	"unicode"
)

const (
	// Auth
	MinAuthHashLength = 64 // SHA-256 hex
	MinSaltLength     = 16
	MaxHashLength     = 255

	// Data
	MaxCiphertextLen  = 100000 // 100KB
	MaxIVLen          = 64
	MaxAuthTagLen     = 64
	MaxServiceNameLen = 255

	// Users
	MinPasswordLen = 12
	MaxPasswordLen = 128
	MaxEmailLen    = 255

	// Items
	MaxItemsPerSync = 1000
)

// Validate email format
func ValidateEmail(email string) error {

	if len(email) == 0 || len(email) > MaxEmailLen {
		return fmt.Errorf("invalid email length: %d", len(email))
	}

	pattern := regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	if !pattern.MatchString(email) {
		return fmt.Errorf("invalid email format")
	}

	return nil
}

// Password validator
func ValidatePassword(password string) error {

	if len(password) < MinPasswordLen || len(password) > MaxPasswordLen {
		return fmt.Errorf("password must be between %d and %d characters", MinPasswordLen, MaxPasswordLen)
	}

	hasUpper, hasLower, hasDigit, hasSpecial := false, false, false, false

	for _, ch := range password {
		switch {
		case unicode.IsUpper(ch):
			hasUpper = true
		case unicode.IsLower(ch):
			hasLower = true
		case unicode.IsDigit(ch):
			hasDigit = true
		case !unicode.IsLetter(ch) && !unicode.IsDigit(ch):
			hasSpecial = true
		}
	}

	if !hasUpper {
		return fmt.Errorf("password must contain at least one uppercase letter")
	}
	if !hasLower {
		return fmt.Errorf("password must contain at least one lowercase letter")
	}
	if !hasDigit {
		return fmt.Errorf("password must contain at least one digit")
	}
	if !hasSpecial {
		return fmt.Errorf("password must contain at least one special character")
	}

	return nil
}

// Validate SHA-256 hash
func ValidateAuthHash(hash string) error {
	if len(hash) != MinAuthHashLength {
		return fmt.Errorf("invalid auth hash length: expected %d, got %d", MinAuthHashLength, len(hash))
	}

	// Must be hex
	pattern := regexp.MustCompile(`^[a-f0-9]{64}$`)
	if !pattern.MatchString(hash) {
		return fmt.Errorf("invalid auth hash format: must be hexadecimal")
	}

	return nil
}

// Validate salt
func ValidateSalt(salt string) error {
	if len(salt) < MinSaltLength || len(salt) > MaxHashLength {
		return fmt.Errorf("invalid salt length: %d", len(salt))
	}

	// Must be hex
	pattern := regexp.MustCompile(`^[a-f0-9]+$`)
	if !pattern.MatchString(salt) {
		return fmt.Errorf("invalid salt format: must be hexadecimal")
	}

	return nil
}

// Validate encrypted data
func ValidateCiphertext(ct string) error {
	if len(ct) == 0 {
		return fmt.Errorf("ciphertext cannot be empty")
	}
	if len(ct) > MaxCiphertextLen {
		return fmt.Errorf("ciphertext too large: %d bytes (max %d)", len(ct), MaxCiphertextLen)
	}
	return nil
}

// Validate IV vector
func ValidateIV(iv string) error {
	if len(iv) == 0 {
		return fmt.Errorf("IV cannot be empty")
	}
	if len(iv) > MaxIVLen {
		return fmt.Errorf("IV too long: %d (max %d)", len(iv), MaxIVLen)
	}

	// Must be hex
	pattern := regexp.MustCompile(`^[a-f0-9]+$`)
	if !pattern.MatchString(iv) {
		return fmt.Errorf("invalid IV format: must be hexadecimal")
	}

	return nil
}

// Validate authTag from GCM
func ValidateAuthTag(tag *string) error {

	if tag == nil {
		return nil
	}

	if len(*tag) == 0 {
		return fmt.Errorf("auth tag cannot be empty string")
	}
	if len(*tag) > MaxAuthTagLen {
		return fmt.Errorf("auth tag too long: %d (max %d)", len(*tag), MaxAuthTagLen)
	}

	// Must be hex
	pattern := regexp.MustCompile(`^[a-f0-9]+$`)
	if !pattern.MatchString(*tag) {
		return fmt.Errorf("invalid auth tag format: must be hexadecimal")
	}

	return nil
}

// Validate service name
func ValidateServiceName(name *string) error {
	if name == nil {
		return nil
	}

	if len(*name) == 0 || len(*name) > MaxServiceNameLen {
		return fmt.Errorf("invalid service name length: %d (max %d)", len(*name), MaxServiceNameLen)
	}

	// Allow regex bellow
	pattern := regexp.MustCompile(`^[a-zA-Z0-9\s\-_\.]+$`)
	if !pattern.MatchString(*name) {
		return fmt.Errorf("invalid characters in service name")
	}

	return nil
}

// Validate item type
func ValidateItemType(itemType string) error {
	switch itemType {
	case "login", "card", "note":
		return nil
	default:
		return fmt.Errorf("invalid item type: %s", itemType)
	}
}

// Validate deviuce UUID
func ValidateDeviceID(deviceID string) error {
	if len(deviceID) == 0 {
		return fmt.Errorf("device ID cannot be empty")
	}

	// UUID v4 format check
	pattern := regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
	if !pattern.MatchString(deviceID) {
		return fmt.Errorf("invalid device ID format")
	}

	return nil
}

// ValidateUUID
func ValidateUUID(id string) error {
	if len(id) == 0 {
		return fmt.Errorf("ID cannot be empty")
	}

	pattern := regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
	if !pattern.MatchString(id) {
		return fmt.Errorf("invalid UUID format")
	}

	return nil
}

// Validate PEM key
func ValidatePublicKey(key string) error {
	if len(key) == 0 {
		return fmt.Errorf("public key cannot be empty")
	}

	// Must be PEM format
	if !regexp.MustCompile(`^-----BEGIN PUBLIC KEY-----`).MatchString(key) {
		return fmt.Errorf("invalid public key format: must be PEM")
	}

	return nil
}

// Must be encrypted
func ValidateEncryptedPrivateKey(key string) error {
	if len(key) == 0 {
		return fmt.Errorf("encrypted private key cannot be empty")
	}

	// Must not be empty
	if len(key) < 100 { // Must be very long
		return fmt.Errorf("encrypted private key appears too short")
	}

	return nil
}
