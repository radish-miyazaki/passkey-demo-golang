package database

import (
	"database/sql"
	"log"

	_ "modernc.org/sqlite"
)

var DB *sql.DB

func Init() error {
	var err error
	DB, err = sql.Open("sqlite", "./passkey.db")
	if err != nil {
		return err
	}

	if err := DB.Ping(); err != nil {
		return err
	}

	if err := migrate(); err != nil {
		return err
	}

	log.Println("Database initialized successfully")
	return nil
}

func migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		username TEXT UNIQUE NOT NULL,
		display_name TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS credentials (
		id BLOB PRIMARY KEY,
		user_id TEXT NOT NULL,
		public_key BLOB NOT NULL,
		attestation_type TEXT,
		aaguid BLOB,
		sign_count INTEGER DEFAULT 0,
		flags INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (user_id) REFERENCES users(id)
	);
	`

	if _, err := DB.Exec(schema); err != nil {
		return err
	}

	// Migration: add flags column if not exists
	_, _ = DB.Exec("ALTER TABLE credentials ADD COLUMN flags INTEGER DEFAULT 0")

	return nil
}

func Close() {
	if DB != nil {
		DB.Close()
	}
}
