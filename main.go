package main

import (
	"encoding/gob"
	"log"
	"passkey-demo/database"
	"passkey-demo/handlers"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
)

func main() {
	// Register types for session serialization
	gob.Register(&webauthn.SessionData{})

	// Initialize database
	if err := database.Init(); err != nil {
		log.Fatal("Failed to initialize database:", err)
	}
	defer database.Close()

	// Initialize WebAuthn
	if err := handlers.InitWebAuthn("localhost", "http://localhost:8080"); err != nil {
		log.Fatal("Failed to initialize WebAuthn:", err)
	}

	// Setup Gin
	r := gin.Default()

	// Session middleware
	store := cookie.NewStore([]byte("passkey-demo-secret-key-change-in-production"))
	store.Options(sessions.Options{
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		SameSite: 2, // Lax
	})
	r.Use(sessions.Sessions("passkey_session", store))

	// Static files
	r.Static("/static", "./static")
	r.StaticFile("/", "./static/index.html")

	// API routes
	api := r.Group("/api")
	{
		api.POST("/register/begin", handlers.RegisterBegin)
		api.POST("/register/finish", handlers.RegisterFinish)
		api.POST("/login/begin", handlers.LoginBegin)
		api.POST("/login/finish", handlers.LoginFinish)
		api.GET("/me", handlers.GetMe)
		api.POST("/logout", handlers.Logout)
	}

	log.Println("Server starting on http://localhost:8080")
	if err := r.Run(":8080"); err != nil {
		log.Fatal("Failed to start server:", err)
	}
}
