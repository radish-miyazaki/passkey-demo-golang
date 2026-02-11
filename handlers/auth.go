package handlers

import (
	"net/http"
	"passkey-demo/models"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
)

var WebAuthn *webauthn.WebAuthn

func InitWebAuthn(rpID, rpOrigin string) error {
	var err error
	WebAuthn, err = webauthn.New(&webauthn.Config{
		RPDisplayName: "Passkey Demo",
		RPID:          rpID,
		RPOrigins:     []string{rpOrigin},
	})
	return err
}

type RegisterBeginRequest struct {
	Username    string `json:"username" binding:"required"`
	DisplayName string `json:"displayName"`
}

func RegisterBegin(c *gin.Context) {
	var req RegisterBeginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return
	}

	displayName := req.DisplayName
	if displayName == "" {
		displayName = req.Username
	}

	// Check if user already exists
	existingUser, _ := models.GetUserByUsername(req.Username)
	if existingUser != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Username already exists"})
		return
	}

	// Create new user
	user, err := models.CreateUser(req.Username, displayName)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create user"})
		return
	}

	// Generate registration options
	options, session, err := WebAuthn.BeginRegistration(user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to begin registration"})
		return
	}

	// Store session data
	sess := sessions.Default(c)
	sess.Set("webauthn_session", session)
	sess.Set("user_id", user.ID)
	sess.Save()

	c.JSON(http.StatusOK, options)
}

func RegisterFinish(c *gin.Context) {
	sess := sessions.Default(c)
	sessionData := sess.Get("webauthn_session")
	userID := sess.Get("user_id")

	if sessionData == nil || userID == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No registration session found"})
		return
	}

	webauthnSession, ok := sessionData.(*webauthn.SessionData)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid session data"})
		return
	}

	user, err := models.GetUserByID(userID.(string))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "User not found"})
		return
	}

	// Finish registration
	credential, err := WebAuthn.FinishRegistration(user, *webauthnSession, c.Request)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to finish registration: " + err.Error()})
		return
	}

	// Save credential
	if err := models.SaveCredential(user.ID, credential); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to save credential"})
		return
	}

	// Clear registration session
	sess.Delete("webauthn_session")
	sess.Set("authenticated_user", user.ID)
	sess.Save()

	c.JSON(http.StatusOK, gin.H{"message": "Registration successful"})
}

type LoginBeginRequest struct {
	Username string `json:"username" binding:"required"`
}

func LoginBegin(c *gin.Context) {
	var req LoginBeginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return
	}

	user, err := models.GetUserByUsername(req.Username)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}

	if len(user.WebAuthnCredentials()) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No credentials registered"})
		return
	}

	options, session, err := WebAuthn.BeginLogin(user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to begin login"})
		return
	}

	sess := sessions.Default(c)
	sess.Set("webauthn_session", session)
	sess.Set("user_id", user.ID)
	sess.Save()

	c.JSON(http.StatusOK, options)
}

func LoginFinish(c *gin.Context) {
	sess := sessions.Default(c)
	sessionData := sess.Get("webauthn_session")
	userID := sess.Get("user_id")

	if sessionData == nil || userID == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No login session found"})
		return
	}

	webauthnSession, ok := sessionData.(*webauthn.SessionData)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid session data"})
		return
	}

	user, err := models.GetUserByID(userID.(string))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "User not found"})
		return
	}

	credential, err := WebAuthn.FinishLogin(user, *webauthnSession, c.Request)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to finish login: " + err.Error()})
		return
	}

	// Update sign count
	models.UpdateCredentialSignCount(credential.ID, credential.Authenticator.SignCount)

	// Clear login session and set authenticated user
	sess.Delete("webauthn_session")
	sess.Delete("user_id")
	sess.Set("authenticated_user", user.ID)
	sess.Save()

	c.JSON(http.StatusOK, gin.H{"message": "Login successful"})
}

func GetMe(c *gin.Context) {
	sess := sessions.Default(c)
	userID := sess.Get("authenticated_user")

	if userID == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Not authenticated"})
		return
	}

	user, err := models.GetUserByID(userID.(string))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "User not found"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"id":          user.ID,
		"username":    user.Username,
		"displayName": user.DisplayName,
		"createdAt":   user.CreatedAt,
	})
}

func Logout(c *gin.Context) {
	sess := sessions.Default(c)
	sess.Clear()
	sess.Save()

	c.JSON(http.StatusOK, gin.H{"message": "Logged out"})
}
