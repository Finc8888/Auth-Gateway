package middleware

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"economicon/internal/auth"
	"economicon/internal/config"
	"economicon/internal/models"
)

type contextKey string

const claimsKey contextKey = "claims"

func Logger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.RequestURI, time.Since(start))
	})
}

func CORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Set("Access-Control-Allow-Credentials", "true")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

var (
	rateLimiter = make(map[string]*rate)
	mu          sync.Mutex
)

type rate struct {
	count     int
	resetTime time.Time
}

func RateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := r.RemoteAddr
		mu.Lock()
		defer mu.Unlock()

		if rl, exists := rateLimiter[ip]; exists {
			if time.Now().Before(rl.resetTime) {
				if rl.count >= 100 {
					http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
					return
				}
				rl.count++
			} else {
				rateLimiter[ip] = &rate{count: 1, resetTime: time.Now().Add(time.Minute)}
			}
		} else {
			rateLimiter[ip] = &rate{count: 1, resetTime: time.Now().Add(time.Minute)}
		}

		next.ServeHTTP(w, r)
	})
}

func RequireAuth(db *sql.DB, cfg *config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("auth_token")
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "Not authenticated"})
			return
		}

		claims, err := auth.ParseToken(cookie.Value, cfg.JWTSecret)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "Invalid token"})
			return
		}

		hash := auth.TokenHash(cookie.Value)
		var sessionID int64
		err = db.QueryRow(
			`SELECT id FROM sessions WHERE token_hash = ? AND expires_at > NOW()`,
			hash,
		).Scan(&sessionID)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "Session expired"})
			return
		}

		ctx := context.WithValue(r.Context(), claimsKey, claims)

		// Sliding refresh: если токен истекает менее чем через 2 часа, выдаём новый.
		// До этого момента сессия продлевалась только в Verify (forward_auth /admin/),
		// из-за чего пользователь дашборда терял сессию ровно через 24 ч после входа.
		if claims.ExpiresAt != nil && time.Until(claims.ExpiresAt.Time) < 2*time.Hour {
			user := &models.User{
				ID:       claims.UserID,
				Username: claims.Username,
				Email:    claims.Email,
				Role:     claims.Role,
			}
			newToken, err := auth.SignToken(user, cfg.JWTSecret)
			if err == nil {
				auth.DeleteSessionByHash(db, hash)
				auth.SaveSession(db, user.ID, newToken, r)
				auth.SetAuthCookie(w, newToken)
			}
		}

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func RequireRole(role string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims := GetClaims(r)
		if claims == nil || claims.Role != role {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]string{"error": "Forbidden"})
			return
		}

		next.ServeHTTP(w, r)
	})
}

func GetClaims(r *http.Request) *auth.Claims {
	claims, _ := r.Context().Value(claimsKey).(*auth.Claims)
	return claims
}
