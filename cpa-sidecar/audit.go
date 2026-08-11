package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type auditConfig struct {
	enabled bool
	url     string
	token   string
}

type auditEvent struct {
	Actor    string `json:"actor"`
	Action   string `json:"action"`
	Target   string `json:"target"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Source   string `json:"source"`
}

type auditEmitter struct {
	enabled  bool
	endpoint string
	token    string
	client   *http.Client
	queue    chan auditEvent
	done     chan struct{}
	close    sync.Once
	wg       sync.WaitGroup
	dropped  atomic.Uint64
}

func newAuditEmitter(cfg auditConfig) (*auditEmitter, error) {
	emitter := &auditEmitter{}
	if !cfg.enabled {
		return emitter, nil
	}
	if strings.TrimSpace(cfg.url) == "" || strings.TrimSpace(cfg.token) == "" {
		return nil, errors.New("AUDIT_ENABLED requires WATCHTOWER_URL and AUDIT_INGEST_TOKEN")
	}
	emitter.enabled = true
	emitter.endpoint = strings.TrimRight(cfg.url, "/") + "/events"
	emitter.token = cfg.token
	emitter.client = &http.Client{Timeout: 2 * time.Second}
	emitter.queue = make(chan auditEvent, 256)
	emitter.done = make(chan struct{})
	emitter.wg.Add(1)
	go emitter.run()
	return emitter, nil
}

func (e *auditEmitter) Emit(event auditEvent) {
	if e == nil || !e.enabled {
		return
	}
	event.Source = "cpa-sidecar"
	select {
	case e.queue <- event:
	default:
		dropped := e.dropped.Add(1)
		if dropped == 1 || dropped%1024 == 0 {
			slog.Warn("CPA audit queue full; event dropped", "action", event.Action, "dropped_total", dropped)
		}
	}
}

func (e *auditEmitter) Close() {
	if e == nil || !e.enabled {
		return
	}
	e.close.Do(func() { close(e.done) })
	e.wg.Wait()
}

func (e *auditEmitter) run() {
	defer e.wg.Done()
	for {
		select {
		case event := <-e.queue:
			e.post(event)
		case <-e.done:
			return
		}
	}
}

func (e *auditEmitter) post(event auditEvent) {
	body, err := json.Marshal(event)
	if err != nil {
		slog.Warn("marshal CPA audit event", "error", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		slog.Warn("build CPA audit request", "error", err)
		return
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		slog.Warn("post CPA audit event", "error", err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= http.StatusMultipleChoices {
		slog.Warn("Watchtower rejected CPA audit event", "status", resp.StatusCode)
	}
}

func auditDetail(method string, status int) string {
	return fmt.Sprintf("method=%s status=%d", method, status)
}
