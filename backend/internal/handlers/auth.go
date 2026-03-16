package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"economicon/internal/auth"
	"economicon/internal/config"
	"economicon/internal/models"
)

var emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func setAuthCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "auth_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   false,
		MaxAge:   86400,
	})
}

func clearAuthCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "auth_token",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   false,
		MaxAge:   -1,
	})
}

func saveSession(db *sql.DB, userID int64, token string, r *http.Request) error {
	hash := auth.TokenHash(token)
	ip := r.RemoteAddr
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		ip = strings.Split(fwd, ",")[0]
	}
	ua := r.UserAgent()
	if len(ua) > 512 {
		ua = ua[:512]
	}

	_, err := db.Exec(
		`INSERT INTO sessions (user_id, token_hash, ip, user_agent, expires_at)
		 VALUES (?, ?, ?, ?, ?)`,
		userID, hash, ip, ua, time.Now().Add(24*time.Hour),
	)
	return err
}

func logAudit(db *sql.DB, userID *int64, action, target string, r *http.Request) {
	ip := r.RemoteAddr
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		ip = strings.Split(fwd, ",")[0]
	}
	db.Exec(
		`INSERT INTO audit_log (user_id, action, target, ip) VALUES (?, ?, ?, ?)`,
		userID, action, target, ip,
	)
}

func Register(db *sql.DB, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonError(w, "Invalid request body", http.StatusBadRequest)
			return
		}

		req.Username = strings.TrimSpace(req.Username)
		req.Email = strings.TrimSpace(strings.ToLower(req.Email))

		if len(req.Username) < 3 || len(req.Username) > 50 {
			jsonError(w, "Username must be between 3 and 50 characters", http.StatusBadRequest)
			return
		}
		if !emailRegex.MatchString(req.Email) {
			jsonError(w, "Invalid email address", http.StatusBadRequest)
			return
		}
		if len(req.Password) < 6 {
			jsonError(w, "Password must be at least 6 characters", http.StatusBadRequest)
			return
		}

		var exists int
		err := db.QueryRow(
			`SELECT COUNT(*) FROM users WHERE (username = ? OR email = ?) AND deleted_at IS NULL`,
			req.Username, req.Email,
		).Scan(&exists)
		if err != nil {
			jsonError(w, "Database error", http.StatusInternalServerError)
			return
		}
		if exists > 0 {
			jsonError(w, "Username or email already taken", http.StatusConflict)
			return
		}

		user := &models.User{
			Username: req.Username,
			Email:    req.Email,
			Role:     "user",
		}
		if err := user.SetPassword(req.Password); err != nil {
			jsonError(w, "Failed to hash password", http.StatusInternalServerError)
			return
		}

		result, err := db.Exec(
			`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
			user.Username, user.Email, user.PasswordHash, user.Role,
		)
		if err != nil {
			jsonError(w, "Failed to create user", http.StatusInternalServerError)
			return
		}

		user.ID, _ = result.LastInsertId()
		user.CreatedAt = time.Now()

		token, err := auth.SignToken(user, cfg.JWTSecret)
		if err != nil {
			jsonError(w, "Failed to create token", http.StatusInternalServerError)
			return
		}

		if err := saveSession(db, user.ID, token, r); err != nil {
			jsonError(w, "Failed to create session", http.StatusInternalServerError)
			return
		}

		setAuthCookie(w, token)
		logAudit(db, &user.ID, "register", user.Email, r)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"user": map[string]interface{}{
				"id":       user.ID,
				"username": user.Username,
				"email":    user.Email,
				"role":     user.Role,
			},
		})
	}
}

func Login(db *sql.DB, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonError(w, "Invalid request body", http.StatusBadRequest)
			return
		}

		req.Email = strings.TrimSpace(strings.ToLower(req.Email))

		var user models.User
		err := db.QueryRow(
			`SELECT id, username, email, password_hash, role, created_at
			 FROM users WHERE email = ? AND deleted_at IS NULL`,
			req.Email,
		).Scan(&user.ID, &user.Username, &user.Email, &user.PasswordHash, &user.Role, &user.CreatedAt)
		if err != nil {
			jsonError(w, "Invalid email or password", http.StatusUnauthorized)
			return
		}

		if !user.CheckPassword(req.Password) {
			logAudit(db, &user.ID, "login_failed", user.Email, r)
			jsonError(w, "Invalid email or password", http.StatusUnauthorized)
			return
		}

		token, err := auth.SignToken(&user, cfg.JWTSecret)
		if err != nil {
			jsonError(w, "Failed to create token", http.StatusInternalServerError)
			return
		}

		if err := saveSession(db, user.ID, token, r); err != nil {
			jsonError(w, "Failed to create session", http.StatusInternalServerError)
			return
		}

		setAuthCookie(w, token)
		logAudit(db, &user.ID, "login", user.Email, r)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"user": map[string]interface{}{
				"id":       user.ID,
				"username": user.Username,
				"email":    user.Email,
				"role":     user.Role,
			},
		})
	}
}

func Verify(db *sql.DB, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("auth_token")
		if err != nil {
			jsonError(w, "Not authenticated", http.StatusUnauthorized)
			return
		}

		claims, err := auth.ParseToken(cookie.Value, cfg.JWTSecret)
		if err != nil {
			clearAuthCookie(w)
			jsonError(w, "Invalid token", http.StatusUnauthorized)
			return
		}

		hash := auth.TokenHash(cookie.Value)
		var sessionID int64
		err = db.QueryRow(
			`SELECT id FROM sessions WHERE token_hash = ? AND expires_at > NOW()`,
			hash,
		).Scan(&sessionID)
		if err != nil {
			clearAuthCookie(w)
			jsonError(w, "Session expired or invalid", http.StatusUnauthorized)
			return
		}

		w.Header().Set("X-Auth-User", fmt.Sprintf("%d", claims.UserID))
		w.Header().Set("X-Auth-Role", claims.Role)
		w.Header().Set("X-Auth-Username", claims.Username)

		// Sliding refresh: if token expires in less than 2 hours, issue a new one
		if claims.ExpiresAt != nil && time.Until(claims.ExpiresAt.Time) < 2*time.Hour {
			user := &models.User{
				ID:       claims.UserID,
				Username: claims.Username,
				Email:    claims.Email,
				Role:     claims.Role,
			}
			newToken, err := auth.SignToken(user, cfg.JWTSecret)
			if err == nil {
				// Delete old session, create new one
				db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hash)
				saveSession(db, user.ID, newToken, r)
				setAuthCookie(w, newToken)
			}
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	}
}

func Logout(db *sql.DB, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("auth_token")
		if err == nil {
			hash := auth.TokenHash(cookie.Value)
			db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hash)

			claims, err := auth.ParseToken(cookie.Value, cfg.JWTSecret)
			if err == nil {
				logAudit(db, &claims.UserID, "logout", claims.Email, r)
			}
		}

		clearAuthCookie(w)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"message": "Logged out"})
	}
}

func Me(db *sql.DB, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("auth_token")
		if err != nil {
			jsonError(w, "Not authenticated", http.StatusUnauthorized)
			return
		}

		claims, err := auth.ParseToken(cookie.Value, cfg.JWTSecret)
		if err != nil {
			jsonError(w, "Invalid token", http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"id":       claims.UserID,
			"username": claims.Username,
			"email":    claims.Email,
			"role":     claims.Role,
		})
	}
}
