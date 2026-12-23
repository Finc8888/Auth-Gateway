package handlers

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"economicon/internal/config"
	"economicon/internal/middleware"
)

// Notification center: cron/relay → app bell.
// Global queue in <STATE_DIR>/notifications.json (newest last, capped at maxNotifications).
// Per-user read pointer in <STATE_DIR>/notify_read_<uid>.json.
// Ingest (PostNotify) is guarded by X-Notify-Token shared secret (env NOTIFY_TOKEN).

const (
	maxNotifications = 50
	maxNotifyTitle   = 200
	maxNotifyBody    = 4000
	maxNotifySrc     = 60
)

var notifyMu sync.Mutex

type Notification struct {
	ID     int64  `json:"id"`
	TS     string `json:"ts"`
	Source string `json:"source"`
	Title  string `json:"title"`
	Body   string `json:"body"`
}

type notifyQueue struct {
	Notifications []Notification `json:"notifications"`
}

func notificationsPath(cfg *config.Config) string {
	return filepath.Join(cfg.StateDir, "notifications.json")
}

func notifyReadPath(cfg *config.Config, userID int64) string {
	return filepath.Join(cfg.StateDir, fmt.Sprintf("notify_read_%d.json", userID))
}

func loadQueue(cfg *config.Config) notifyQueue {
	var q notifyQueue
	if data, err := os.ReadFile(notificationsPath(cfg)); err == nil {
		_ = json.Unmarshal(data, &q)
	}
	return q
}

// writeAtomicFile writes data to path via tmp + fsync + rename (same pattern as PutState).
func writeAtomicFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	f.Close()
	return os.Rename(tmp, path)
}

func truncateStr(s string, max int) string {
	r := []rune(s)
	if len(r) > max {
		return string(r[:max])
	}
	return s
}

// PostNotify ingests a notification (cron relay, monitoring, etc.).
func PostNotify(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg.NotifyToken == "" {
			jsonError(w, "Notification ingest is disabled", http.StatusServiceUnavailable)
			return
		}
		token := r.Header.Get("X-Notify-Token")
		if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(cfg.NotifyToken)) != 1 {
			jsonError(w, "Invalid or missing X-Notify-Token", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			jsonError(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		var payload struct {
			Source string `json:"source"`
			Title  string `json:"title"`
			Body   string `json:"body"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			jsonError(w, "Invalid payload ({source, title, body})", http.StatusBadRequest)
			return
		}
		if payload.Title == "" {
			jsonError(w, "Field 'title' is required", http.StatusBadRequest)
			return
		}

		n := Notification{
			// ID в микросекундах, НЕ наносекундах: int64-нано (~1.8e18) >
			// 2^53 — JS теряет точность, mark-read шлёт округлённый last_read,
			// указатель навсегда отстаёт от max id → сервер вечно unread=1.
			// Микро (~1.8e15) точно представимы double'ом до ~2311 года.
			ID:     time.Now().UnixMicro(),
			TS:     time.Now().UTC().Format(time.RFC3339),
			Source: truncateStr(payload.Source, maxNotifySrc),
			Title:  truncateStr(payload.Title, maxNotifyTitle),
			Body:   truncateStr(payload.Body, maxNotifyBody),
		}

		notifyMu.Lock()
		q := loadQueue(cfg)
		q.Notifications = append(q.Notifications, n)
		if len(q.Notifications) > maxNotifications {
			q.Notifications = q.Notifications[len(q.Notifications)-maxNotifications:]
		}
		body, err := json.Marshal(q)
		notifyMu.Unlock()
		if err != nil {
			jsonError(w, "Serialization failed", http.StatusInternalServerError)
			return
		}
		if err := writeAtomicFile(notificationsPath(cfg), body); err != nil {
			jsonError(w, "Storage unavailable", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"status": "queued", "id": n.ID})
	}
}

// GetNotifications serves the queue + per-user unread count.
func GetNotifications(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims := middleware.GetClaims(r)
		if claims == nil {
			jsonError(w, "Not authenticated", http.StatusUnauthorized)
			return
		}

		q := loadQueue(cfg)
		var lastRead int64
		if data, err := os.ReadFile(notifyReadPath(cfg, claims.UserID)); err == nil {
			var ptr struct {
				LastRead int64 `json:"last_read"`
			}
			if json.Unmarshal(data, &ptr) == nil {
				lastRead = ptr.LastRead
			}
		}

		unread := 0
		for _, n := range q.Notifications {
			if n.ID > lastRead {
				unread++
			}
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"notifications": q.Notifications,
			"unread":        unread,
			"last_read":     lastRead,
		})
	}
}

// PostNotificationsRead advances the user's read pointer.
func PostNotificationsRead(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims := middleware.GetClaims(r)
		if claims == nil {
			jsonError(w, "Not authenticated", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			jsonError(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var payload struct {
			LastRead int64 `json:"last_read"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		_ = json.NewDecoder(r.Body).Decode(&payload) // empty body → 0
		if payload.LastRead == 0 {
			// Default: mark everything currently in the queue as read.
			q := loadQueue(cfg)
			for _, n := range q.Notifications {
				if n.ID > payload.LastRead {
					payload.LastRead = n.ID
				}
			}
		}

		body, _ := json.Marshal(map[string]int64{"last_read": payload.LastRead})
		if err := writeAtomicFile(notifyReadPath(cfg, claims.UserID), body); err != nil {
			jsonError(w, "Storage unavailable", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"status": "ok", "last_read": payload.LastRead})
	}
}
