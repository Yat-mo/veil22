package clientctl

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"veil22/pkg/mux"
	"veil22/pkg/router"
	"veil22/pkg/stats"
)

func TestRouteEndpointAuthAndHotSwitch(t *testing.T) {
	rt := router.New(router.ModeGlobal, nil)
	pool := mux.NewPool(mux.PoolConfig{})
	defer pool.Close()
	srv, err := Start("127.0.0.1:0", "secret-tok", Meta{Version: "test"}, pool, stats.New(), rt, &LogRing{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	base := "http://" + srv.Addr()

	// Unauthorized request rejected.
	resp, err := http.Post(base+"/route?mode=rule", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// Authorized switch to rule via JSON body.
	req, _ := http.NewRequest(http.MethodPost, base+"/route", strings.NewReader(`{"mode":"rule"}`))
	req.Header.Set("Authorization", "Bearer secret-tok")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || rt.Mode() != router.ModeRule {
		t.Fatalf("expected 200 & ModeRule, got code=%d mode=%s", resp.StatusCode, rt.Mode())
	}

	// Check /status reflects route_mode = "rule".
	sreq, _ := http.NewRequest(http.MethodGet, base+"/status", nil)
	sreq.Header.Set("Authorization", "Bearer secret-tok")
	sresp, err := http.DefaultClient.Do(sreq)
	if err != nil {
		t.Fatal(err)
	}
	var st StatusResponse
	_ = json.NewDecoder(sresp.Body).Decode(&st)
	_ = sresp.Body.Close()
	if st.RouteMode != "rule" {
		t.Fatalf("expected status route_mode=rule, got %q", st.RouteMode)
	}

	// Invalid mode rejected with 400.
	bad, _ := http.NewRequest(http.MethodPost, base+"/route?mode=bogus", nil)
	bad.Header.Set("Authorization", "Bearer secret-tok")
	bresp, err := http.DefaultClient.Do(bad)
	if err != nil {
		t.Fatal(err)
	}
	_ = bresp.Body.Close()
	if bresp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for bogus mode, got %d", bresp.StatusCode)
	}

	// Switch to direct mode.
	reqD, _ := http.NewRequest(http.MethodPost, base+"/route?mode=direct", nil)
	reqD.Header.Set("Authorization", "Bearer secret-tok")
	rD, err := http.DefaultClient.Do(reqD)
	if err != nil {
		t.Fatal(err)
	}
	_ = rD.Body.Close()
	if rD.StatusCode != http.StatusOK || rt.Mode() != router.ModeDirect {
		t.Fatalf("expected ModeDirect, got code=%d mode=%s", rD.StatusCode, rt.Mode())
	}

	// Switch back to rule and hot-reload custom rules via /rules.
	reqR, _ := http.NewRequest(http.MethodPost, base+"/route?mode=rule", nil)
	reqR.Header.Set("Authorization", "Bearer secret-tok")
	_, _ = http.DefaultClient.Do(reqR)

	rulesBody := `{"apple_cn_direct":true,"microsoft_cn_direct":true,"games_cn_direct":true,"synology_direct":true,"bypass_private":true,"block_quic":true,"adblock":true,"custom_rules":["DOMAIN-SUFFIX,mybank.example,DIRECT"]}`
	rReq, _ := http.NewRequest(http.MethodPost, base+"/rules", strings.NewReader(rulesBody))
	rReq.Header.Set("Authorization", "Bearer secret-tok")
	rResp, err := http.DefaultClient.Do(rReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK || rt.CustomRuleCount() != 1 {
		t.Fatalf("expected /rules 200 & 1 custom rule, got code=%d count=%d", rResp.StatusCode, rt.CustomRuleCount())
	}

	// Verify /rules/test reports custom direct hit.
	tReq, _ := http.NewRequest(http.MethodGet, base+"/rules/test?target=app.mybank.example", nil)
	tReq.Header.Set("Authorization", "Bearer secret-tok")
	tResp, err := http.DefaultClient.Do(tReq)
	if err != nil {
		t.Fatal(err)
	}
	var tr struct {
		OK     bool   `json:"ok"`
		Action string `json:"action"`
		Rule   string `json:"rule"`
	}
	_ = json.NewDecoder(tResp.Body).Decode(&tr)
	_ = tResp.Body.Close()
	if !tr.OK || tr.Action != "direct" || tr.Rule != "CUSTOM:SUFFIX" {
		t.Fatalf("unexpected /rules/test reply: %+v", tr)
	}

	// Verify /connections GET & DELETE.
	rt.RecordEvent("tcp", "github.com:443", router.Decision{Action: router.ActionProxy, Label: "proxy", Rule: "FORCE-PROXY"})
	cReq, _ := http.NewRequest(http.MethodGet, base+"/connections", nil)
	cReq.Header.Set("Authorization", "Bearer secret-tok")
	cResp, err := http.DefaultClient.Do(cReq)
	if err != nil {
		t.Fatal(err)
	}
	var cr struct {
		Items []router.ConnRecord `json:"items"`
	}
	_ = json.NewDecoder(cResp.Body).Decode(&cr)
	_ = cResp.Body.Close()
	if len(cr.Items) != 1 || cr.Items[0].Target != "github.com:443" {
		t.Fatalf("expected 1 connection record, got %+v", cr.Items)
	}
	dReq, _ := http.NewRequest(http.MethodDelete, base+"/connections", nil)
	dReq.Header.Set("Authorization", "Bearer secret-tok")
	_, _ = http.DefaultClient.Do(dReq)
	if len(rt.RecentConnections()) != 0 {
		t.Fatalf("expected connections cleared")
	}

	// Switch back to global via query string.
	req2, _ := http.NewRequest(http.MethodPost, base+"/route?mode=global", nil)
	req2.Header.Set("Authorization", "Bearer secret-tok")
	r2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusOK || rt.Mode() != router.ModeGlobal {
		t.Fatalf("expected ModeGlobal, got code=%d mode=%s", r2.StatusCode, rt.Mode())
	}
}
