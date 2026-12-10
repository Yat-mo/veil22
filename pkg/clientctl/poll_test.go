package clientctl

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"veil22/pkg/router"
	"veil22/pkg/stats"
)

func pollServer(tb testing.TB, n int) *Server {
	tb.Helper()
	opts := router.DefaultOptions()
	for i := 0; i < n; i++ {
		opts.CustomRules = append(opts.CustomRules, fmt.Sprintf("DOMAIN-SUFFIX,service-%05d.example.net,DIRECT", i))
	}
	s := &Server{counter: stats.New(), router: router.NewWithOptions(router.ModeRule, nil, opts), logs: &LogRing{}, started: time.Now()}
	s.logs.Add("ready")
	return s
}

// The status summary must differ from full status only in the optional config
// payload and live measurements. Older clients still need the full response.
func TestCompactStatusProjection(t *testing.T) {
	for _, n := range []int{0, 1, 120, 1000} {
		s := pollServer(t, n)
		for _, logs := range []string{"0", "1"} {
			read := func(path string) map[string]json.RawMessage {
				w := httptest.NewRecorder()
				s.handleStatus(w, httptest.NewRequest("GET", path, nil))
				var m map[string]json.RawMessage
				if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
					t.Fatal(err)
				}
				return m
			}
			full := read("/status?logs=" + logs)
			summary := read("/status?compact=1&logs=" + logs)
			if _, ok := summary["rule_options"]; ok {
				t.Fatal("compact poll sent full rule options")
			}
			var o router.Options
			if err := json.Unmarshal(full["rule_options"], &o); err != nil || len(o.CustomRules) != n {
				t.Fatalf("legacy options: n=%d err=%v", n, err)
			}
			delete(full, "rule_options")
			if len(summary) != len(full) {
				t.Fatalf("lost fields: %d != %d", len(summary), len(full))
			}
			for k, v := range full {
				got, ok := summary[k]
				if !ok || (k != "mem_bytes" && k != "uptime_sec" && string(got) != string(v)) {
					t.Fatalf("field %s: %s != %s", k, got, v)
				}
			}
			if string(summary["custom_rule_count"]) != fmt.Sprint(n) || (summary["logs"] != nil) != (logs == "1") {
				t.Fatal("count or log projection incorrect")
			}
		}
	}
}

// Same client URL on both revisions. Measure the handler separately from
// localhost TCP + HTTP + reading the complete body. Neither measures VPN speed.
func BenchmarkAppStatusPoll(b *testing.B) {
	for _, n := range []int{0, 1000, 10000} {
		s := pollServer(b, n)
		path := "/status?compact=1"
		for _, viaHTTP := range []bool{false, true} {
			label := "handler"
			if viaHTTP {
				label = "loopback"
			}
			b.Run(fmt.Sprintf("%s/rules_%d", label, n), func(b *testing.B) {
				var size int64
				b.ReportAllocs()
				if viaHTTP {
					ts := httptest.NewServer(s.auth(s.handleStatus))
					defer ts.Close()
					client := ts.Client()
					req, _ := http.NewRequest("GET", ts.URL+path, nil)
					// Ignore the host's system proxy even in developer VPN environments.
					client.Transport.(*http.Transport).Proxy = nil
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						resp, err := client.Do(req)
						if err != nil {
							b.Fatal(err)
						}
						size, err = io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
						if err != nil || resp.StatusCode != 200 {
							b.Fatalf("status %d: %v", resp.StatusCode, err)
						}
					}
				} else {
					req := httptest.NewRequest("GET", path, nil)
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						w := httptest.NewRecorder()
						s.handleStatus(w, req)
						size = int64(w.Body.Len())
					}
				}
				b.StopTimer()
				b.ReportMetric(float64(size), "body-B/op")
			})
		}
	}
}
