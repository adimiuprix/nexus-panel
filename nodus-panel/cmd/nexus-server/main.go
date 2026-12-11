package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"nodus-panel-go/internal/config"
	"nodus-panel-go/internal/db"
	"nodus-panel-go/internal/httpapi"
	"nodus-panel-go/internal/linux"
	"nodus-panel-go/internal/services"
)

func main() {
	config.LoadDotEnv()

	portFlag := flag.String("port", "", "HTTP listen port (overrides PORT env var)")
	hostFlag := flag.String("host", "", "HTTP listen host (overrides HOST env var)")
	flag.Parse()

	store, err := db.Open()
	if err != nil {
		log.Fatalf("Failed to open NEXUS SQLite database: %v", err)
	}
	defer db.Close()

	linux.StartMetricsCollector()

	cp := services.NewControlPlane(store)
	router := httpapi.NewRouter(cp)

	port := strings.TrimSpace(*portFlag)
	if port == "" {
		port = config.GetPort()
	}
	host := strings.TrimSpace(*hostFlag)
	if host == "" {
		host = config.GetHost()
	}

	srv := &http.Server{
		Addr:              host + ":" + port,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("NEXUS Panel server (Go) listening on http://%s:%s", host, port)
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
