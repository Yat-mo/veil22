package platform

import (
	"context"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	rootsOnce  sync.Once
	cachedPool *x509.CertPool
)

// DefaultFallbackDNS servers used when /etc/resolv.conf is absent (e.g. Android CGO_ENABLED=0).
var DefaultFallbackDNS = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
	"1.1.1.1:53",
	"8.8.8.8:53",
}

// ConfigureDNS installs a pure-Go fallback DNS resolver when custom servers are provided
// or when /etc/resolv.conf does not exist (standard on Android with CGO_ENABLED=0).
func ConfigureDNS(servers []string) {
	var clean []string
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		clean = append(clean, s)
	}
	if len(clean) == 0 {
		if _, err := os.Stat("/etc/resolv.conf"); err == nil {
			return
		}
		clean = DefaultFallbackDNS
	}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			var lastErr error
			for _, srv := range clean {
				c, err := d.DialContext(ctx, network, srv)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

// SystemRootCAs returns the OS root CA pool supplemented with Android's APEX/system
// certificate directories so pure-Go (GOOS=linux CGO_ENABLED=0) binaries verify
// genuine TLS 1.3 decoy certificates cleanly on Android 8-16.
func SystemRootCAs() *x509.CertPool {
	rootsOnce.Do(func() {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		androidDirs := []string{
			"/apex/com.android.conscrypt/cacerts",
			"/system/etc/security/cacerts",
		}
		for _, dir := range androidDirs {
			entries, derr := os.ReadDir(dir)
			if derr != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				raw, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
				if rerr == nil {
					pool.AppendCertsFromPEM(raw)
				}
			}
		}
		cachedPool = pool
	})
	return cachedPool
}

// TuneTCP applies low-latency, high-throughput socket options (TCP_NODELAY + keepalive).
func TuneTCP(conn net.Conn) {
	if conn == nil {
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
}
