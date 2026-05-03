package handlers

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"jwks-server/internal/keys"

	"github.com/golang-jwt/jwt/v5"
)

var rateLimiter = make(map[string][]time.Time)
var rateMutex sync.Mutex

func allowRequest(ip string) bool {
	rateMutex.Lock()
	defer rateMutex.Unlock()

	now := time.Now()
	windowStart := now.Add(-1 * time.Second)

	var recent []time.Time
	for _, t := range rateLimiter[ip] {
		if t.After(windowStart) {
			recent = append(recent, t)
		}
	}

	if len(recent) >= 10 {
		rateLimiter[ip] = recent
		return false
	}

	recent = append(recent, now)
	rateLimiter[ip] = recent
	return true
}

func AuthHandler(manager *keys.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {

		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		ip := r.RemoteAddr
		ip = strings.Split(ip, ":")[0]

		if !allowRequest(ip) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}

		expired := r.URL.Query().Get("expired")

		var key *keys.Key
		if expired == "true" {
			key = manager.GetExpiredKey()
		} else {
			key = manager.GetValidKey()
		}

		claims := jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(key.ExpiresAt),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "jwks-server",
			Subject:   "fake-user",
		}

		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["kid"] = key.Kid

		signed, err := token.SignedString(key.PrivateKey)
		if err != nil {
			http.Error(w, "could not sign token", http.StatusInternalServerError)
			return
		}

		// log successful auth request

		_, _ = keys.DB().Exec(
			"INSERT INTO auth_logs (request_ip, request_timestamp, user_id) VALUES (?, ?, ?)",
			ip,
			time.Now().Unix(),
			nil,
		)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"token":"` + signed + `"}`))
	}
}
