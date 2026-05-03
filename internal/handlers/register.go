package handlers

import (
	"encoding/hex"
	"encoding/json"
	"net/http"

	"jwks-server/internal/keys"

	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

type RegisterRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
}

type RegisterResponse struct {
	Password string `json:"password"`
}

func hashPassword(password string) string {
	salt := []byte("randomsalt")

	hash := argon2.IDKey(
		[]byte(password),
		salt,
		1,
		64*1024,
		4,
		32,
	)

	return hex.EncodeToString(hash)
}

func RegisterHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req RegisterRequest
		err := json.NewDecoder(r.Body).Decode(&req)
		if err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}

		password := uuid.New().String()
		passwordHash := hashPassword(password)

		_, err = keys.DB().Exec(
			"INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
			req.Username,
			passwordHash,
			req.Email,
		)

		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)

		json.NewEncoder(w).Encode(RegisterResponse{
			Password: password,
		})
	}
}
