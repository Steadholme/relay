package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		if err := runHealthcheck(); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	cfg, err := configFromEnv()
	if err != nil {
		slog.Error("invalid configuration", "error", err)
		os.Exit(1)
	}

	auditor, err := newAuditEmitter(cfg.audit)
	if err != nil {
		slog.Error("invalid audit configuration", "error", err)
		os.Exit(1)
	}
	defer auditor.Close()

	handler, err := newProxyHandler(cfg, auditor)
	if err != nil {
		slog.Error("build proxy handler", "error", err)
		os.Exit(1)
	}

	server := &http.Server{
		Addr:              cfg.listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	shutdownCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-shutdownCtx.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if errShutdown := server.Shutdown(ctx); errShutdown != nil {
			slog.Warn("graceful shutdown failed", "error", errShutdown)
		}
	}()

	slog.Info("CPA management sidecar listening", "addr", cfg.listenAddr, "upstream", cfg.upstream.Redacted())
	if errServe := server.ListenAndServe(); errServe != nil && !errors.Is(errServe, http.ErrServerClosed) {
		slog.Error("HTTP server failed", "error", errServe)
		os.Exit(1)
	}
}

func runHealthcheck() error {
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Get(envOrDefault("CPA_SIDECAR_HEALTH_URL", "http://127.0.0.1:8318/readyz"))
	if err != nil {
		return fmt.Errorf("healthcheck request: %w", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck status: %s", response.Status)
	}
	return nil
}
