package clientctl

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"veil22/pkg/mux"
	"veil22/pkg/router"
	"veil22/pkg/stats"
)

func BenchmarkHandleStatus(b *testing.B) {
	srv := &Server{
		meta:    Meta{Version: "1.2.0", Mode: "direct-aead"},
		pool:    &mux.Pool{},
		counter: stats.New(),
		router:  router.New(router.ModeRule, nil),
		logs:    &LogRing{},
		started: time.Now(),
	}
	req := httptest.NewRequest(http.MethodGet, "/status", nil)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		srv.handleStatus(w, req)
	}
}
