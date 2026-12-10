package clientctl

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"

	"veil22/pkg/router"
)

func TestConnectionLimitPreservesNewestAndCounters(t *testing.T) {
	s := pollServer(t, 0)
	for i := 0; i < 137; i++ {
		s.router.RecordEvent("tcp", fmt.Sprint(i), router.Decision{Action: router.ActionProxy})
	}
	for _, tc := range []struct {
		query string
		n     int
	}{{"", 120}, {"?limit=30", 30}, {"?limit=0", 0}, {"?limit=-1", 120}, {"?limit=bad", 120}, {"?limit=999", 120}} {
		w := httptest.NewRecorder()
		s.handleConnections(w, httptest.NewRequest("GET", "/connections"+tc.query, nil))
		var reply struct {
			Items []router.ConnRecord
			Proxy uint64 `json:"proxy_conns"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		if reply.Items == nil || len(reply.Items) != tc.n || reply.Proxy != 137 {
			t.Fatalf("query=%q len=%d proxy=%d", tc.query, len(reply.Items), reply.Proxy)
		}
		for i, r := range reply.Items {
			if r.ID != uint64(137-i) {
				t.Fatalf("query=%q row=%d id=%d", tc.query, i, r.ID)
			}
		}
	}
}
