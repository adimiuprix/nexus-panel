package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"nexus-panel-go/internal/config"
	"nexus-panel-go/internal/db"
	"nexus-panel-go/internal/httpapi"
	"nexus-panel-go/internal/linux"
	"nexus-panel-go/internal/services"
)

func main() {
	config.LoadDotEnv()

	store, err := db.Open()
	if err != nil {
		log.Fatalf("Failed to open NEXUS SQLite database: %v", err)
	}
	defer db.Close()

	linux.StartMetricsCollector()

	cp := services.NewControlPlane(store)
	router := httpapi.NewRouter(cp)

	port := config.GetPort()
	srv := &http.Server{
		Addr:              "0.0.0.0:" + port,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("NEXUS Panel server (Go) listening on http://0.0.0.0:%s", port)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	<-quit
	log.Println("Shutting down NEXUS Panel server (Go)...")
	cp.Terminal.CloseAllSessions()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
