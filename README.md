# Passkey Sample Application

A sample application demonstrating Passkey (WebAuthn/FIDO2) authentication using Go (Gin) + SQLite3.

## Tech Stack

- **Backend**: Go 1.21+ / Gin framework
- **Authentication Library**: go-webauthn/webauthn
- **Database**: SQLite3 (modernc.org/sqlite - no CGO required)
- **Frontend**: HTML/JavaScript (Vanilla JS)

## Setup

```bash
# Install dependencies
go mod tidy

# Start server
go run main.go
```

Once the server is running, open http://localhost:8080 in your browser.

## Usage

### Registration
1. Select the "Register" tab
2. Enter a username (display name is optional)
3. Click the "Register Passkey" button
4. Follow the browser's passkey creation dialog

### Login
1. Select the "Login" tab
2. Enter your registered username
3. Click the "Login with Passkey" button
4. Follow the browser's passkey authentication dialog

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | / | Main page |
| POST | /api/register/begin | Generate registration options |
| POST | /api/register/finish | Complete registration |
| POST | /api/login/begin | Generate login challenge |
| POST | /api/login/finish | Verify login |
| GET | /api/me | Get current user info |
| POST | /api/logout | Logout |

## ER Diagram

```mermaid
erDiagram
    users ||--o{ credentials : "has"

    users {
        TEXT id PK "UUID"
        TEXT username UK "Username"
        TEXT display_name "Display Name"
        DATETIME created_at "Created At"
    }

    credentials {
        BLOB id PK "Credential ID"
        TEXT user_id FK "User ID"
        BLOB public_key "Public Key"
        TEXT attestation_type "Attestation Type"
        BLOB aaguid "Authenticator ID"
        INTEGER sign_count "Sign Counter"
        INTEGER flags "Flags"
        DATETIME created_at "Created At"
    }
```

## Notes

- This sample is for development and learning purposes
- Set an appropriate session secret for production environments
- HTTPS is recommended for non-localhost environments
