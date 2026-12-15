package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"economicon/internal/config"
	"economicon/internal/database"
	"economicon/internal/handlers"
	"economicon/internal/middleware"
)

func main() {
	cfg := config.Load()

	db, err := database.New(cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}
	defer db.Close()

	if err := database.RunMigrations(db, "./migrations"); err != nil {
		log.Fatalf("Failed to run migrations: %v", err)
	}

	mux := http.NewServeMux()

	apiHandler := handlers.NewAPIHandler(db)

	// Public API routes
	mux.HandleFunc("/api/health", apiHandler.Health)
	mux.HandleFunc("/api/users", apiHandler.GetUsers)
	mux.HandleFunc("/api/users/create", apiHandler.CreateUser)

	// Public auth routes
	mux.HandleFunc("POST /api/auth/register", handlers.Register(db, cfg))
	mux.HandleFunc("POST /api/auth/login", handlers.Login(db, cfg))
	mux.HandleFunc("GET /api/auth/verify", handlers.Verify(db, cfg))
	mux.HandleFunc("POST /api/auth/logout", handlers.Logout(db, cfg))
	mux.HandleFunc("GET /api/auth/me", handlers.Me(db, cfg))

	// Admin routes (protected)
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("GET /api/admin/users", handlers.GetUsers(db))
	adminMux.HandleFunc("POST /api/admin/users/create", handlers.CreateUser(db, cfg))
	adminMux.HandleFunc("DELETE /api/admin/users/{id}", handlers.DeleteUser(db))
	adminMux.HandleFunc("PATCH /api/admin/users/{id}/role", handlers.UpdateRole(db))
	adminMux.HandleFunc("GET /api/admin/stats", handlers.GetStats(db))
	adminMux.HandleFunc("GET /api/admin/audit", handlers.GetAuditLog(db))
	adminMux.HandleFunc("PATCH /api/admin/users/{id}/password", handlers.AdminResetPassword(db, cfg))
	adminMux.HandleFunc("GET /api/admin/users/{id}/permissions", handlers.GetUserPermissions(db))
	adminMux.HandleFunc("POST /api/admin/users/{id}/permissions", handlers.GrantPermission(db))
	adminMux.HandleFunc("DELETE /api/admin/users/{id}/permissions/{perm}", handlers.RevokePermission(db))

	// Wrap admin routes with auth + role middleware
	mux.Handle("/api/admin/", middleware.RequireAuth(db, cfg, middleware.RequireRole("admin", adminMux)))

	// User cloud state (protected — any authenticated user, own file only)
	stateMux := http.NewServeMux()
	stateMux.HandleFunc("GET /api/state", handlers.GetState(cfg))
	stateMux.HandleFunc("PUT /api/state", handlers.PutState(cfg))
	mux.Handle("/api/state", middleware.RequireAuth(db, cfg, stateMux))

	// Self-service password change (session-authenticated)
	passwordMux := http.NewServeMux()
	passwordMux.HandleFunc("POST /api/auth/password", handlers.ChangeOwnPassword(db, cfg))
	mux.Handle("/api/auth/password", middleware.RequireAuth(db, cfg, passwordMux))

	// Notification center: /api/notify — token-guarded ingest (cron relay),
	// /api/notifications[/read] — session-authenticated for the frontend.
	mux.HandleFunc("POST /api/notify", handlers.PostNotify(cfg))
	notifyMux := http.NewServeMux()
	notifyMux.HandleFunc("GET /api/notifications", handlers.GetNotifications(cfg))
	notifyMux.HandleFunc("POST /api/notifications/read", handlers.PostNotificationsRead(cfg))
	mux.Handle("/api/notifications", middleware.RequireAuth(db, cfg, notifyMux))
	mux.Handle("/api/notifications/", middleware.RequireAuth(db, cfg, notifyMux))

	handler := middleware.CORS(
		middleware.Logger(
			middleware.RateLimit(mux),
		),
	)

	srv := &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Printf("Server starting on port %s", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down server...")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		log.Fatalf("Server forced to shutdown: %v", err)
	}

	log.Println("Server exited")
}
