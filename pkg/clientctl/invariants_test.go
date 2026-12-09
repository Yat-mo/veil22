package clientctl

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"veil22/pkg/router"
	"veil22/pkg/stats"
)

func TestLogRingRedactsCaseInsensitiveURI(t *testing.T) {
	var lr LogRing
	lr.Add("connect VEIL22://secretpsk@1.2.3.4:443?pub=abc")
	lr.Add("connect Veil22://secretpsk@1.2.3.4:443?pub=abc")
	lr.Add("safe line")
	snap := lr.Snapshot()
	if len(snap) != 1 || snap[0] != "safe line" {
		t.Fatalf("LogRing leaked uppercase URI: %v", snap)
	}
}

func TestHandleStatusNilPoolDoesNotPanic(t *testing.T) {
	srv := &Server{
		meta:    Meta{Version: "1.2.0"},
		pool:    nil,
		counter: stats.New(),
		router:  router.New(router.ModeRule, nil),
		logs:    &LogRing{},
		started: time.Now(),
	}
	w := httptest.NewRecorder()
	srv.handleStatus(w, httptest.NewRequest(http.MethodGet, "/status", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestHandleStopRejectsGET(t *testing.T) {
	stopped := false
	srv := &Server{onStop: func() { stopped = true }}
	w := httptest.NewRecorder()
	srv.auth(srv.handleStop)(w, httptest.NewRequest(http.MethodGet, "/stop", nil))
	if w.Code != http.StatusMethodNotAllowed || stopped {
		t.Fatalf("GET /stop should be rejected (CSRF), got code=%d stopped=%v", w.Code, stopped)
	}
}

func TestAuthRequiresBearerPrefix(t *testing.T) {
	srv := &Server{token: "s3cr3t"}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	req.Header.Set("Authorization", "s3cr3t") // missing "Bearer " prefix
	called := false
	srv.auth(func(w http.ResponseWriter, r *http.Request) { called = true })(w, req)
	if called || w.Code != http.StatusUnauthorized {
		t.Fatalf("auth accepted raw token without Bearer prefix: code=%d called=%v", w.Code, called)
	}
}
