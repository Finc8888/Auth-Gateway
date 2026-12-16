package auth

import (
	"database/sql"
	"net/http"
	"strings"
	"time"
)

// SetAuthCookie ставит HttpOnly-куку с JWT (общая для всех хендлеров и middleware).
func SetAuthCookie(w http.ResponseWriter, token string) {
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

// ClearAuthCookie удаляет куку авторизации.
func ClearAuthCookie(w http.ResponseWriter) {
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

// SaveSession сохраняет сессию в БД (хеш токена, IP, UA, срок 24 ч).
func SaveSession(db *sql.DB, userID int64, token string, r *http.Request) error {
	hash := TokenHash(token)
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

// DeleteSessionByHash удаляет сессию по хешу токена.
func DeleteSessionByHash(db *sql.DB, hash string) {
	db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hash)
}
