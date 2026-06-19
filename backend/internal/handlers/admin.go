package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"economicon/internal/config"
	"economicon/internal/middleware"
	"economicon/internal/models"
)

// adminProtectedPermissions — permissions that cannot be revoked from admin users.
// Removing these would lock admin out of the system.
var adminProtectedPermissions = map[string]bool{
	"dashboard":       true,
	"admin":           true,
	"widget_settings": true,
}

func isAdminUser(db *sql.DB, userID int64) bool {
	var role string
	err := db.QueryRow("SELECT role FROM users WHERE id = ? AND deleted_at IS NULL", userID).Scan(&role)
	return err == nil && role == "admin"
}

func GetUsers(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims := middleware.GetClaims(r)

		rows, err := db.Query(`
			SELECT id, username, email, role, created_at, deleted_at
			FROM users
			ORDER BY created_at DESC
		`)
		if err != nil {
			jsonError(w, "Database error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		var users []map[string]interface{}
		for rows.Next() {
			var u models.User
			if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.Role, &u.CreatedAt, &u.DeletedAt); err != nil {
				continue
			}
			perms := getUserPermissions(db, u.ID)
			entry := map[string]interface{}{
				"id":          u.ID,
				"username":    u.Username,
				"email":       u.Email,
				"role":        u.Role,
				"permissions": perms,
				"created_at":  u.CreatedAt,
				"is_self":     claims != nil && claims.UserID == u.ID,
			}
			if u.DeletedAt.Valid {
				entry["deleted_at"] = u.DeletedAt.Time
			} else {
				entry["deleted_at"] = nil
			}
			users = append(users, entry)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(users)
	}
}

func DeleteUser(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			jsonError(w, "Invalid user ID", http.StatusBadRequest)
			return
		}

		// Prevent admin from deleting themselves
		claims := middleware.GetClaims(r)
		if claims != nil && claims.UserID == id {
			jsonError(w, "Cannot delete your own account", http.StatusForbidden)
			return
		}

		_, err = db.Exec("UPDATE users SET deleted_at = NOW() WHERE id = ?", id)
		if err != nil {
			jsonError(w, "Database error", http.StatusInternalServerError)
			return
		}

		// Delete active sessions for the user
		db.Exec("DELETE FROM sessions WHERE user_id = ?", id)

		// Notify downstream services to delete user data
		notifyDownstreamDeletion(id)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"message": "User deleted successfully",
		})
	}
}

func notifyDownstreamDeletion(userID int64) {
	chatAPI := os.Getenv("CHAT_API_URL")
	if chatAPI == "" {
		chatAPI = "http://gladys-chat-api:8082"
	}
	url := fmt.Sprintf("%s/internal/users/%d", chatAPI, userID)
	req, err := http.NewRequest("DELETE", url, nil)
	if err != nil {
		log.Printf("Failed to create chat cleanup request: %v", err)
		return
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Printf("Failed to notify Chat API of user deletion (id=%d): %v", userID, err)
		return
	}
	resp.Body.Close()
	log.Printf("Chat API notified of user deletion (id=%d): status %d", userID, resp.StatusCode)
}

func GetStats(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var totalUsers, activeUsers, activeSessions int
		db.QueryRow("SELECT COUNT(*) FROM users").Scan(&totalUsers)
		db.QueryRow("SELECT COUNT(*) FROM users WHERE deleted_at IS NULL").Scan(&activeUsers)
		db.QueryRow("SELECT COUNT(*) FROM sessions WHERE expires_at > NOW()").Scan(&activeSessions)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]int{
			"total_users":     totalUsers,
			"active_users":    activeUsers,
			"active_sessions": activeSessions,
		})
	}
}

func CreateUser(db *sql.DB, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
			Role     string `json:"role"`
		}

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonError(w, "Invalid request body", http.StatusBadRequest)
			return
		}

		if req.Role != "admin" && req.Role != "user" {
			req.Role = "user"
		}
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

		user := &models.User{
			Username: req.Username,
			Email:    req.Email,
			Role:     req.Role,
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

func UpdateRole(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			jsonError(w, "Invalid user ID", http.StatusBadRequest)
			return
		}

		// Prevent admin from demoting themselves
		claims := middleware.GetClaims(r)
		if claims != nil && claims.UserID == id {
			jsonError(w, "Cannot change your own role", http.StatusForbidden)
			return
		}

		var req struct {
			Role string `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonError(w, "Invalid request body", http.StatusBadRequest)
			return
		}

		if req.Role != "admin" && req.Role != "user" {
			jsonError(w, "Role must be 'admin' or 'user'", http.StatusBadRequest)
			return
		}

		result, err := db.Exec("UPDATE users SET role = ? WHERE id = ? AND deleted_at IS NULL", req.Role, id)
		if err != nil {
			jsonError(w, "Database error", http.StatusInternalServerError)
			return
		}

		rows, _ := result.RowsAffected()
		if rows == 0 {
			jsonError(w, "User not found", http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"message": "Role updated successfully",
		})
	}
}

func GetUserPermissions(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			jsonError(w, "Invalid user ID", http.StatusBadRequest)
			return
		}
		perms := getUserPermissions(db, id)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(perms)
	}
}

func GrantPermission(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			jsonError(w, "Invalid user ID", http.StatusBadRequest)
			return
		}

		var req struct {
			Permission string `json:"permission"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonError(w, "Invalid request body", http.StatusBadRequest)
			return
		}

		validPerms := map[string]bool{"dashboard": true, "chat": true, "jobs": true, "blog": true, "admin": true, "widget_settings": true, "sketchbook": true}
		if !validPerms[req.Permission] {
			jsonError(w, "Invalid permission", http.StatusBadRequest)
			return
		}

		grantPermission(db, id, req.Permission)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"message": "Permission granted"})
	}
}

func RevokePermission(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			jsonError(w, "Invalid user ID", http.StatusBadRequest)
			return
		}

		perm := r.PathValue("perm")

		// Protect core permissions for admin users
		if adminProtectedPermissions[perm] && isAdminUser(db, id) {
			jsonError(w, fmt.Sprintf("Cannot revoke '%s' from admin user", perm), http.StatusForbidden)
			return
		}

		db.Exec(`DELETE FROM user_permissions WHERE user_id = ? AND permission = ?`, id, perm)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"message": "Permission revoked"})
	}
}

func GetAuditLog(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query(`
			SELECT a.id, a.user_id, u.username, a.action, a.target, a.ip, a.created_at
			FROM audit_log a
			LEFT JOIN users u ON u.id = a.user_id
			ORDER BY a.created_at DESC
			LIMIT 100
		`)
		if err != nil {
			jsonError(w, "Database error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		type auditEntry struct {
			ID        int64     `json:"id"`
			UserID    *int64    `json:"user_id"`
			Username  *string   `json:"username"`
			Action    string    `json:"action"`
			Target    *string   `json:"target"`
			IP        *string   `json:"ip"`
			CreatedAt time.Time `json:"created_at"`
		}

		var entries []auditEntry
		for rows.Next() {
			var e auditEntry
			if err := rows.Scan(&e.ID, &e.UserID, &e.Username, &e.Action, &e.Target, &e.IP, &e.CreatedAt); err != nil {
				continue
			}
			entries = append(entries, e)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(entries)
	}
}
