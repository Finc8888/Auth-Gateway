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

func getUserPermissions(db *sql.DB, userID int64) []string {
	rows, err := db.Query(`SELECT permission FROM user_permissions WHERE user_id = ?`, userID)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var perms []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err == nil {
			perms = append(perms, p)
		}
	}
	return perms
}

func grantPermission(db *sql.DB, userID int64, permission string) {
	db.Exec(
		`INSERT IGNORE INTO user_permissions (user_id, permission) VALUES (?, ?)`,
		userID, permission,
	)
}

const forbiddenHTML = `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>403 — Доступ запрещён</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;
  background:#0f172a;color:#94a3b8;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif}
.card{text-align:center;padding:48px 32px;max-width:440px}
.icon{font-size:56px;margin-bottom:20px}
h1{font-size:22px;font-weight:700;color:#e2e8f0;margin-bottom:12px}
p{font-size:14px;line-height:1.7;margin-bottom:24px}
.project{color:#f59e0b;font-weight:600}
a{display:inline-block;padding:10px 28px;border-radius:8px;background:#06b6d4;
  color:#fff;text-decoration:none;font-weight:600;font-size:14px;transition:opacity .15s}
a:hover{opacity:.85}
</style>
</head>
<body>
<div class="card">
  <div class="icon">🔒</div>
  <h1>Доступ запрещён</h1>
  <p>У вас нет разрешения на доступ к проекту <span class="project">%s</span>.<br>
  Обратитесь к администратору для получения доступа.</p>
  <a href="/">← Вернуться на Dashboard</a>
</div>
</body>
</html>`

func projectFromURI(uri string) string {
	switch {
	case strings.HasPrefix(uri, "/chat"):
		return "chat"
	case strings.HasPrefix(uri, "/jobs"):
		return "jobs"
	case strings.HasPrefix(uri, "/blog"):
		return "blog"
	case strings.HasPrefix(uri, "/admin"):
		return "admin"
	default:
		return "dashboard"
	}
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

		// Check if active user with same username/email exists
		var activeCount int
		err := db.QueryRow(
			`SELECT COUNT(*) FROM users WHERE (username = ? OR email = ?) AND deleted_at IS NULL`,
			req.Username, req.Email,
		).Scan(&activeCount)
		if err != nil {
			jsonError(w, "Database error", http.StatusInternalServerError)
			return
		}
		if activeCount > 0 {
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

		// Check if a soft-deleted user exists — reactivate it
		var deletedID int64
		err = db.QueryRow(
			`SELECT id FROM users WHERE (username = ? OR email = ?) AND deleted_at IS NOT NULL LIMIT 1`,
			req.Username, req.Email,
		).Scan(&deletedID)

		if err == nil {
			// Reactivate: update with new data, clear deleted_at
			_, err = db.Exec(
				`UPDATE users SET username = ?, email = ?, password_hash = ?, role = 'user', deleted_at = NULL WHERE id = ?`,
				user.Username, user.Email, user.PasswordHash, deletedID,
			)
			if err != nil {
				jsonError(w, "Failed to reactivate user", http.StatusInternalServerError)
				return
			}
			user.ID = deletedID
			// Clear old sessions
			db.Exec("DELETE FROM sessions WHERE user_id = ?", deletedID)
			// Clear old permissions
			db.Exec("DELETE FROM user_permissions WHERE user_id = ?", deletedID)
		} else {
			// Create new user
			result, err := db.Exec(
				`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`,
				user.Username, user.Email, user.PasswordHash, user.Role,
			)
			if err != nil {
				jsonError(w, "Failed to create user", http.StatusInternalServerError)
				return
			}
			user.ID, _ = result.LastInsertId()
		}

		user.CreatedAt = time.Now()

		// Only set session/cookie if caller is not already authenticated
		alreadyLoggedIn := false
		if existingCookie, err := r.Cookie("auth_token"); err == nil {
			if _, verifyErr := auth.ParseToken(existingCookie.Value, cfg.JWTSecret); verifyErr == nil {
				alreadyLoggedIn = true
			}
		}

		if !alreadyLoggedIn {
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
		}

		logAudit(db, &user.ID, "register", user.Email, r)

		// Grant default dashboard permission
		grantPermission(db, user.ID, "dashboard")

		perms := getUserPermissions(db, user.ID)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"user": map[string]interface{}{
				"id":          user.ID,
				"username":    user.Username,
				"email":       user.Email,
				"role":        user.Role,
				"permissions": perms,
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

		perms := getUserPermissions(db, user.ID)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"user": map[string]interface{}{
				"id":          user.ID,
				"username":    user.Username,
				"email":       user.Email,
				"role":        user.Role,
				"permissions": perms,
			},
		})
	}
}

func verifyRedirectToLogin(w http.ResponseWriter, r *http.Request) {
	forwardedURI := r.Header.Get("X-Forwarded-Uri")
	if forwardedURI != "" && forwardedURI != "/" {
		http.Redirect(w, r, "/?redirect="+forwardedURI, http.StatusTemporaryRedirect)
		return
	}
	jsonError(w, "Not authenticated", http.StatusUnauthorized)
}

func Verify(db *sql.DB, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("auth_token")
		if err != nil {
			verifyRedirectToLogin(w, r)
			return
		}

		claims, err := auth.ParseToken(cookie.Value, cfg.JWTSecret)
		if err != nil {
			clearAuthCookie(w)
			verifyRedirectToLogin(w, r)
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
			verifyRedirectToLogin(w, r)
			return
		}

		w.Header().Set("X-Auth-User", fmt.Sprintf("%d", claims.UserID))
		w.Header().Set("X-Auth-Role", claims.Role)
		w.Header().Set("X-Auth-Username", claims.Username)

		var perms []string
		if claims.Role == "admin" {
			// Admin always has all permissions regardless of DB state
			perms = []string{"dashboard", "blog", "jobs", "chat", "admin", "widget_settings", "sketchbook"}
		} else {
			perms = getUserPermissions(db, claims.UserID)
		}
		w.Header().Set("X-Auth-Permissions", strings.Join(perms, ","))

		// Check permission for the requested project
		forwardedURI := r.Header.Get("X-Forwarded-Uri")
		if forwardedURI != "" {
			project := projectFromURI(forwardedURI)
			if project != "" && project != "admin" {
				hasAccess := false
				for _, p := range perms {
					if p == project {
						hasAccess = true
						break
					}
				}
				if !hasAccess {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprintf(w, forbiddenHTML, project)
					return
				}
			}
		}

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

		perms := getUserPermissions(db, claims.UserID)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"id":          claims.UserID,
			"username":    claims.Username,
			"email":       claims.Email,
			"role":        claims.Role,
			"permissions": perms,
		})
	}
}
