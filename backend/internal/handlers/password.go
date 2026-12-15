package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"

	"economicon/internal/config"
	"economicon/internal/middleware"
	"economicon/internal/models"
)

// Password management.
// - AdminResetPassword: admin sets a new password for any user (PATCH /api/admin/users/{id}/password).
// - ChangeOwnPassword: any authenticated user changes own password (POST /api/auth/password),
//   current password required.
// Both revoke ALL sessions of the affected user (sessions live in DB) and write an audit entry.

const minPasswordLen = 6 // consistent with Register/CreateUser

func validateNewPassword(w http.ResponseWriter, password string) bool {
	if len(password) < minPasswordLen {
		jsonError(w, "Пароль слишком короткий (мин. "+strconv.Itoa(minPasswordLen)+" символов)", http.StatusBadRequest)
		return false
	}
	return true
}

func revokeSessions(db *sql.DB, userID int64) (int64, error) {
	res, err := db.Exec(`DELETE FROM sessions WHERE user_id = ?`, userID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// AdminResetPassword — admin sets a new password for a user by ID.
func AdminResetPassword(db *sql.DB, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			jsonError(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			jsonError(w, "Invalid user ID", http.StatusBadRequest)
			return
		}

		var payload struct {
			Password string `json:"password"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			jsonError(w, "Invalid payload ({password})", http.StatusBadRequest)
			return
		}
		if !validateNewPassword(w, payload.Password) {
			return
		}

		var (
			email        string
			passwordHash string
			deletedAt    sql.NullTime
		)
		err = db.QueryRow(`SELECT email, password_hash, deleted_at FROM users WHERE id = ?`, id).
			Scan(&email, &passwordHash, &deletedAt)
		if err == sql.ErrNoRows {
			jsonError(w, "User not found", http.StatusNotFound)
			return
		}
		if err != nil {
			jsonError(w, "Database error", http.StatusInternalServerError)
			return
		}
		if deletedAt.Valid {
			jsonError(w, "User is deleted", http.StatusBadRequest)
			return
		}

		u := &models.User{PasswordHash: passwordHash}
		if err := u.SetPassword(payload.Password); err != nil {
			jsonError(w, "Failed to hash password", http.StatusInternalServerError)
			return
		}
		if _, err := db.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, u.PasswordHash, id); err != nil {
			jsonError(w, "Database error", http.StatusInternalServerError)
			return
		}

		revoked, err := revokeSessions(db, id)
		if err != nil {
			jsonError(w, "Password changed but session revocation failed", http.StatusInternalServerError)
			return
		}

		claims := middleware.GetClaims(r)
		logAudit(db, &claims.UserID, "password_reset", email, r)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":       "ok",
			"sessions_revoked": revoked,
		})
	}
}

// ChangeOwnPassword — self-service change with current password verification.
func ChangeOwnPassword(db *sql.DB, cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			jsonError(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		claims := middleware.GetClaims(r)
		if claims == nil {
			jsonError(w, "Not authenticated", http.StatusUnauthorized)
			return
		}

		var payload struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			jsonError(w, "Invalid payload ({current_password, new_password})", http.StatusBadRequest)
			return
		}
		if !validateNewPassword(w, payload.NewPassword) {
			return
		}

		var passwordHash string
		err := db.QueryRow(`SELECT password_hash FROM users WHERE id = ? AND deleted_at IS NULL`, claims.UserID).
			Scan(&passwordHash)
		if err == sql.ErrNoRows {
			jsonError(w, "User not found", http.StatusNotFound)
			return
		}
		if err != nil {
			jsonError(w, "Database error", http.StatusInternalServerError)
			return
		}

		u := &models.User{PasswordHash: passwordHash}
		if !u.CheckPassword(payload.CurrentPassword) {
			logAudit(db, &claims.UserID, "password_change_failed", claims.Email, r)
			jsonError(w, "Текущий пароль неверен", http.StatusForbidden)
			return
		}

		if err := u.SetPassword(payload.NewPassword); err != nil {
			jsonError(w, "Failed to hash password", http.StatusInternalServerError)
			return
		}
		if _, err := db.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, u.PasswordHash, claims.UserID); err != nil {
			jsonError(w, "Database error", http.StatusInternalServerError)
			return
		}

		// Все сессии умирают, включая текущую — клиент должен перелогиниться.
		if _, err := revokeSessions(db, claims.UserID); err != nil {
			jsonError(w, "Password changed but session revocation failed", http.StatusInternalServerError)
			return
		}

		logAudit(db, &claims.UserID, "password_changed", claims.Email, r)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"status": "ok", "relogin_required": true})
	}
}
