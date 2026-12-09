package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	tunlog "github.com/xjasonlyu/tun2socks/v2/log"
)

// Regression property test for commit ed88316 (v1.1.1):
// tun2socks v2.6.0 uses zapcore.ParseLevel which rejects "warning" and calls log.Fatalf
// inside engine.Start(), crashing Android global VPN on startup.
func TestTunLinuxLogLevelAcceptedByTun2Socks(t *testing.T) {
	src, err := os.ReadFile("tun_linux.go")
	if err != nil {
		t.Fatalf("read tun_linux.go: %v", err)
	}
	re := regexp.MustCompile(`const\s+logLevel\s*=\s*"([^"]+)"`)
	m := re.FindSubmatch(src)
	if m == nil {
		t.Fatalf("tun_linux.go missing `const logLevel = \"...\"` guard")
	}
	lvl := string(m[1])
	if _, err := tunlog.ParseLevel(lvl); err != nil {
		t.Fatalf("tun_linux.go logLevel %q rejected by tun2socks: %v", lvl, err)
	}
	// Prove pre-fix value "warning" still fails zapcore.ParseLevel.
	if _, err := tunlog.ParseLevel("warning"); err == nil {
		t.Fatalf("expected pre-fix log level \"warning\" to fail tun2socks ParseLevel")
	}
}

// Regression property test for commit ed88316 (v1.1.1):
// Under bash 5.2 set -u, `local tmp; trap 'rm -rf "$tmp"' RETURN` pops `tmp` BEFORE
// firing RETURN, throwing `tmp: unbound variable`. Simulating scope pop with `unset tmp`
// right before return verifies the fixed trap works across adversarial directory names.
func TestInstallShReturnTrapSafeUnderScopePop(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatalf("read install.sh: %v", err)
	}
	text := string(src)
	if strings.Contains(text, `trap 'rm -rf "$tmp"' RETURN`) {
		t.Fatal("install.sh contains pre-fix unexpanded local variable in RETURN trap")
	}
	if !strings.Contains(text, `printf -v tmp_q '%q' "$tmp"`) {
		t.Fatal("install.sh missing printf -v quoting for RETURN trap")
	}

	// Prove pre-fix pattern FAILS when local `tmp` leaves scope under set -u.
	oldCmd := exec.Command("bash", "-c", `
set -euo pipefail
f() {
  local tmp="$1"
  trap 'rm -rf "$tmp"' RETURN
  unset tmp
}
f "$1"
`, "_", filepath.Join(t.TempDir(), "old"))
	if out, err := oldCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected pre-fix RETURN trap to fail on unset tmp, output=%s", out)
	}

	// Property: fixed pattern cleans up directories with spaces, quotes, and $expansion tokens safely.
	root := t.TempDir()
	names := []string{"plain", "with spaces", "quote'single", `dollar$HOME`, "semi;colon"}
	for _, name := range names {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(dir, "file.bin")
		if err := os.WriteFile(marker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		script := fmt.Sprintf(`
set -euo pipefail
f() {
  local tmp="$1"
  local tmp_q
  printf -v tmp_q '%%q' "$tmp"
  trap "rm -rf -- ${tmp_q}; trap - RETURN" RETURN
  unset tmp
}
f "$1"
`)
		cmd := exec.Command("bash", "-c", script, "_", dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("fixed RETURN trap failed for %q: %v (%s)", name, err, out)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("directory %q was NOT removed by RETURN trap", dir)
		}
	}
}

// Regression property test for install.sh argument validation & syntax safety:
// rejects arithmetic injection in --conns, octal/out-of-range --port, and bogus --padding.
func TestInstallShArgValidation(t *testing.T) {
	scriptPath := filepath.Join("..", "..", "install.sh")
	if out, err := exec.Command("bash", "-n", scriptPath).CombinedOutput(); err != nil {
		t.Fatalf("bash -n install.sh failed: %v\n%s", err, out)
	}
	cases := [][]string{
		{"-y", "--port", "08"},
		{"-y", "--port", "0"},
		{"-y", "--port", "70000"},
		{"-y", "--conns", "a[$(id)]"},
		{"-y", "--conns", "0"},
		{"-y", "--conns", "99"},
		{"-y", "--padding", "evil"},
		{"-y", "--win-kb", "1"},
		{"-y", "--sni", "evil\"quote"},
		{"-y", "--sni", "evil\\slash"},
		{"-y", "--decoy", "a\nb:443"},
	}
	for _, args := range cases {
		cmd := exec.Command("bash", append([]string{scriptPath}, args...)...)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "Invalid") {
			t.Fatalf("install.sh %v: want validation error containing Invalid, got err=%v output=%s", args, err, out)
		}
	}
}
