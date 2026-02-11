package models

import (
	"passkey-demo/database"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

type User struct {
	ID          string
	Username    string
	DisplayName string
	CreatedAt   time.Time
	credentials []webauthn.Credential
}

// WebAuthn User interface implementation
func (u *User) WebAuthnID() []byte {
	return []byte(u.ID)
}

func (u *User) WebAuthnName() string {
	return u.Username
}

func (u *User) WebAuthnDisplayName() string {
	return u.DisplayName
}

func (u *User) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

func (u *User) WebAuthnIcon() string {
	return ""
}

// AddCredential adds a credential to the user
func (u *User) AddCredential(cred webauthn.Credential) {
	u.credentials = append(u.credentials, cred)
}

// Database operations

func CreateUser(username, displayName string) (*User, error) {
	user := &User{
		ID:          uuid.New().String(),
		Username:    username,
		DisplayName: displayName,
		CreatedAt:   time.Now(),
	}

	_, err := database.DB.Exec(
		"INSERT INTO users (id, username, display_name) VALUES (?, ?, ?)",
		user.ID, user.Username, user.DisplayName,
	)
	if err != nil {
		return nil, err
	}

	return user, nil
}

func GetUserByID(id string) (*User, error) {
	user := &User{}
	err := database.DB.QueryRow(
		"SELECT id, username, display_name, created_at FROM users WHERE id = ?",
		id,
	).Scan(&user.ID, &user.Username, &user.DisplayName, &user.CreatedAt)
	if err != nil {
		return nil, err
	}

	// Load credentials
	if err := loadCredentials(user); err != nil {
		return nil, err
	}

	return user, nil
}

func GetUserByUsername(username string) (*User, error) {
	user := &User{}
	err := database.DB.QueryRow(
		"SELECT id, username, display_name, created_at FROM users WHERE username = ?",
		username,
	).Scan(&user.ID, &user.Username, &user.DisplayName, &user.CreatedAt)
	if err != nil {
		return nil, err
	}

	// Load credentials
	if err := loadCredentials(user); err != nil {
		return nil, err
	}

	return user, nil
}

func loadCredentials(user *User) error {
	rows, err := database.DB.Query(
		"SELECT id, public_key, attestation_type, aaguid, sign_count, flags FROM credentials WHERE user_id = ?",
		user.ID,
	)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var cred webauthn.Credential
		var aaguid []byte
		var flags byte
		err := rows.Scan(&cred.ID, &cred.PublicKey, &cred.AttestationType, &aaguid, &cred.Authenticator.SignCount, &flags)
		if err != nil {
			return err
		}
		copy(cred.Authenticator.AAGUID[:], aaguid)
		cred.Flags = webauthn.CredentialFlags{
			UserPresent:    flags&0x01 != 0,
			UserVerified:   flags&0x04 != 0,
			BackupEligible: flags&0x08 != 0,
			BackupState:    flags&0x10 != 0,
		}
		user.credentials = append(user.credentials, cred)
	}

	return rows.Err()
}

func SaveCredential(userID string, cred *webauthn.Credential) error {
	// Encode flags as a single byte
	var flags byte
	if cred.Flags.UserPresent {
		flags |= 0x01
	}
	if cred.Flags.UserVerified {
		flags |= 0x04
	}
	if cred.Flags.BackupEligible {
		flags |= 0x08
	}
	if cred.Flags.BackupState {
		flags |= 0x10
	}

	_, err := database.DB.Exec(
		"INSERT INTO credentials (id, user_id, public_key, attestation_type, aaguid, sign_count, flags) VALUES (?, ?, ?, ?, ?, ?, ?)",
		cred.ID, userID, cred.PublicKey, cred.AttestationType, cred.Authenticator.AAGUID[:], cred.Authenticator.SignCount, flags,
	)
	return err
}

func UpdateCredentialSignCount(credID []byte, signCount uint32) error {
	_, err := database.DB.Exec(
		"UPDATE credentials SET sign_count = ? WHERE id = ?",
		signCount, credID,
	)
	return err
}
