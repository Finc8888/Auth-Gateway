package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"economicon/internal/config"
	"economicon/internal/middleware"
)

// Cloud sync of widget state (variant 1 — manual).
// Snapshot = {updated_at, data: {localStorage_key: value}} per user.
// Storage: <STATE_DIR>/state_<user_id>.json, atomic write (tmp + fsync + rename).

const maxStateSize = 1 << 20 // 1 MB

func stateFilePath(cfg *config.Config, userID int64) string {
	return filepath.Join(cfg.StateDir, fmt.Sprintf("state_%d.json", userID))
}

// GetState serves the user's saved state snapshot (or ?meta=1 for updated_at only).
func GetState(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims := middleware.GetClaims(r)
		if claims == nil {
			jsonError(w, "Not authenticated", http.StatusUnauthorized)
			return
		}
		path := stateFilePath(cfg, claims.UserID)

		if r.URL.Query().Get("meta") == "1" {
			meta := map[string]interface{}{"updated_at": nil}
			if data, err := os.ReadFile(path); err == nil {
				var doc map[string]interface{}
				if json.Unmarshal(data, &doc) == nil {
					meta["updated_at"] = doc["updated_at"]
				}
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(meta)
			return
		}

		data, err := os.ReadFile(path)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"error": "No state saved on server"})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	}
}

// PutState stores a new state snapshot atomically.
func PutState(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims := middleware.GetClaims(r)
		if claims == nil {
			jsonError(w, "Not authenticated", http.StatusUnauthorized)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxStateSize)
		var payload struct {
			Data map[string]string `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			jsonError(w, "Invalid payload (max 1 MB, {data: {...}})", http.StatusBadRequest)
			return
		}
		if payload.Data == nil {
			jsonError(w, "Field 'data' is required", http.StatusBadRequest)
			return
		}

		updated := time.Now().UTC().Format(time.RFC3339)
		body, err := json.Marshal(map[string]interface{}{
			"updated_at": updated,
			"data":       payload.Data,
		})
		if err != nil {
			jsonError(w, "Serialization failed", http.StatusInternalServerError)
			return
		}

		if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
			jsonError(w, "Storage unavailable", http.StatusInternalServerError)
			return
		}

		final := stateFilePath(cfg, claims.UserID)
		tmp := final + ".tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			jsonError(w, "Storage unavailable", http.StatusInternalServerError)
			return
		}
		if _, err := f.Write(body); err != nil {
			f.Close()
			os.Remove(tmp)
			jsonError(w, "Write failed", http.StatusInternalServerError)
			return
		}
		if err := f.Sync(); err != nil {
			f.Close()
			os.Remove(tmp)
			jsonError(w, "Write failed", http.StatusInternalServerError)
			return
		}
		f.Close()

		if err := os.Rename(tmp, final); err != nil {
			os.Remove(tmp)
			jsonError(w, "Write failed", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":     "saved",
			"updated_at": updated,
			"keys":       len(payload.Data),
		})
	}
}
