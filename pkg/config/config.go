package config

import (
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/padding"
	"veil22/pkg/router"
	"veil22/pkg/transport"
)

const (
	ModePhantomTLS = "phantom-tls"
	ModeDirectAEAD = "direct-aead"
)

type UserConfig struct {
	Name string `json:"name"`
	PSK  string `json:"psk"` // base64url/base64 32-byte key
}

type ServerConfig struct {
	Listen           string            `json:"listen"`
	Mode             string            `json:"mode"` // phantom-tls (default) | direct-aead
	PrivateKey       string            `json:"private_key"`
	IdentityPSK      string            `json:"identity_psk"`
	Users            []UserConfig      `json:"users,omitempty"` // omit for single-user (uses identity_psk)
	ServerNames      []string          `json:"server_names,omitempty"`
	Decoy            string            `json:"decoy,omitempty"`
	SNIDecoys        map[string]string `json:"sni_decoys,omitempty"`
	Padding          string            `json:"padding,omitempty"` // default | strict | light | off | inline scheme
	InnerTLSShaping  *bool             `json:"inner_tls_shaping,omitempty"`
	BulkRecordJitter *bool             `json:"bulk_record_jitter,omitempty"`
	MaxTimeDiffSec   int               `json:"max_time_diff_sec,omitempty"`
	NSTGraceMs       int               `json:"nst_grace_ms,omitempty"`
	MaxStreams       int               `json:"max_streams,omitempty"`
	StreamWindowKB   int               `json:"stream_window_kb,omitempty"` // default 8192 (8 MiB)
	BlockUDP443      bool              `json:"block_udp_443,omitempty"`
	CloseStrategy    string            `json:"close_strategy,omitempty"` // fin-drain (default) | rst (direct-aead only)
}

type ClientConfig struct {
	Listen               string          `json:"listen"`
	Server               string          `json:"server"`
	Mode                 string          `json:"mode"`                 // phantom-tls (default) | direct-aead
	RouteMode            string          `json:"route_mode,omitempty"` // global (default) | rule | direct
	RulesPath            string          `json:"rules_path,omitempty"` // optional JSON options or Clash/Bettbox rule file
	RuleOptions          *router.Options `json:"rule_options,omitempty"`
	ServerPublicKey      string          `json:"server_public_key"`
	IdentityPSK          string          `json:"identity_psk,omitempty"` // defaults to user_psk for single-user
	UserPSK              string          `json:"user_psk"`
	SNI                  string          `json:"sni,omitempty"`
	Fingerprint          string          `json:"fingerprint,omitempty"` // chrome | firefox | safari | ios | edge | randomized
	Cipher               string          `json:"cipher,omitempty"`      // aes-256-gcm | aes-128-gcm | chacha20-poly1305
	PQ                   *bool           `json:"pq,omitempty"`          // default true (ML-KEM-768 hybrid)
	Padding              string          `json:"padding,omitempty"`
	SpiderPath           string          `json:"spider_path,omitempty"`
	InnerTLSShaping      *bool           `json:"inner_tls_shaping,omitempty"`
	BulkRecordJitter     *bool           `json:"bulk_record_jitter,omitempty"`
	PoolConnections      int             `json:"pool_connections,omitempty"` // 1 = LIFO reuse; 2..8 = parallel connections
	StreamWindowKB       int             `json:"stream_window_kb,omitempty"` // default 8192 (8 MiB)
	MaxStreamsPerSession int             `json:"max_streams_per_session,omitempty"`
	MinIdleSessions      int             `json:"min_idle_sessions,omitempty"`
	IdleTimeoutSec       int             `json:"idle_timeout_sec,omitempty"`
	KeepaliveSec         int             `json:"keepalive_sec,omitempty"`
	InsecureSkipDecoy    bool            `json:"insecure_skip_decoy_verify,omitempty"`
}

func BoolDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func loadJSON[T any](path string) (*T, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func LoadServerConfig(path string) (*ServerConfig, error) {
	c, err := loadJSON[ServerConfig](path)
	if err != nil {
		return nil, err
	}
	if c.Mode == "" {
		c.Mode = ModePhantomTLS
	}
	if c.Listen == "" {
		c.Listen = "0.0.0.0:443"
	}
	return c, nil
}

func LoadClientConfig(path string) (*ClientConfig, error) {
	c, err := loadJSON[ClientConfig](path)
	if err != nil {
		return nil, err
	}
	if c.Mode == "" {
		c.Mode = ModePhantomTLS
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:1080"
	}
	return c, nil
}

func boundedMaxTimeDiff(sec int) (time.Duration, error) {
	if sec < 0 || sec > 86400 {
		return 0, fmt.Errorf("max_time_diff_sec %d out of range [0, 86400]", sec)
	}
	if sec == 0 {
		return vcrypto.DefaultMaxTimeDiff, nil
	}
	return time.Duration(sec) * time.Second, nil
}

func (c *ServerConfig) BuildKeys() (*ecdh.PrivateKey, [vcrypto.PSKSize]byte, map[[vcrypto.UserIDSize]byte]transport.UserEntry, *padding.Scheme, error) {
	var iPSK [vcrypto.PSKSize]byte
	privBytes, err := vcrypto.DecodeKey(c.PrivateKey, vcrypto.X25519Size)
	if err != nil {
		return nil, iPSK, nil, nil, fmt.Errorf("private_key: %w", err)
	}
	defer vcrypto.Zeroize(privBytes)
	priv, err := vcrypto.ParseX25519Private(privBytes)
	if err != nil {
		return nil, iPSK, nil, nil, fmt.Errorf("private_key: %w", err)
	}
	iBytes, err := vcrypto.DecodeKey(c.IdentityPSK, vcrypto.PSKSize)
	if err != nil {
		return nil, iPSK, nil, nil, fmt.Errorf("identity_psk: %w", err)
	}
	copy(iPSK[:], iBytes)
	vcrypto.Zeroize(iBytes)

	users := make(map[[vcrypto.UserIDSize]byte]transport.UserEntry)
	if len(c.Users) == 0 {
		u := transport.NewUserEntry("default", iPSK)
		users[u.ID] = u
	} else {
		for i, uc := range c.Users {
			ub, err := vcrypto.DecodeKey(uc.PSK, vcrypto.PSKSize)
			if err != nil {
				return nil, iPSK, nil, nil, fmt.Errorf("users[%d] (%s): %w", i, uc.Name, err)
			}
			var uPSK [vcrypto.PSKSize]byte
			copy(uPSK[:], ub)
			vcrypto.Zeroize(ub)
			name := uc.Name
			if name == "" {
				name = fmt.Sprintf("user-%d", i)
			}
			u := transport.NewUserEntry(name, uPSK)
			if prev, dup := users[u.ID]; dup {
				return nil, iPSK, nil, nil, fmt.Errorf("users[%d] (%s) duplicates user ID of %q", i, name, prev.Name)
			}
			users[u.ID] = u
		}
	}
	sc, err := padding.Preset(c.Padding)
	if err != nil {
		return nil, iPSK, nil, nil, fmt.Errorf("padding: %w", err)
	}
	return priv, iPSK, users, sc, nil
}

func (c *ServerConfig) BuildPhantomConfig() (*transport.PhantomServerConfig, error) {
	if c.Decoy == "" && len(c.SNIDecoys) == 0 {
		return nil, errors.New("phantom-tls server requires decoy address (e.g. www.microsoft.com:443)")
	}
	priv, iPSK, users, sc, err := c.BuildKeys()
	if err != nil {
		return nil, err
	}
	snis := make(map[string]bool, len(c.ServerNames))
	for _, s := range c.ServerNames {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			snis[s] = true
		}
	}
	sniDecoys := make(map[string]string, len(c.SNIDecoys))
	for k, v := range c.SNIDecoys {
		sniDecoys[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	maxDiff, err := boundedMaxTimeDiff(c.MaxTimeDiffSec)
	if err != nil {
		return nil, err
	}
	nstGrace := 120 * time.Millisecond
	nstMax := 250 * time.Millisecond
	if c.NSTGraceMs > 0 {
		nstGrace = time.Duration(c.NSTGraceMs) * time.Millisecond
		if nstGrace > nstMax {
			nstMax = nstGrace
		}
	} else if c.NSTGraceMs < 0 {
		nstGrace = -1
	}
	return &transport.PhantomServerConfig{
		PrivateKey:    priv,
		IdentityPSK:   iPSK,
		Users:         users,
		ServerNames:   snis,
		DecoyAddr:     c.Decoy,
		SNIDecoys:     sniDecoys,
		MaxTimeDiff:   maxDiff,
		NSTGrace:      nstGrace,
		NSTMaxGrace:   nstMax,
		PaddingScheme: sc,
		Replay:        vcrypto.NewReplayFilter(maxDiff*2, vcrypto.DefaultReplayMaxEntries),
	}, nil
}

func (c *ServerConfig) BuildDirectConfig() (*transport.DirectServerConfig, error) {
	priv, iPSK, users, sc, err := c.BuildKeys()
	if err != nil {
		return nil, err
	}
	maxDiff, err := boundedMaxTimeDiff(c.MaxTimeDiffSec)
	if err != nil {
		return nil, err
	}
	cs := transport.CloseFINDrain
	if strings.EqualFold(c.CloseStrategy, "rst") {
		cs = transport.CloseUniformRST
	}
	return &transport.DirectServerConfig{
		PrivateKey:    priv,
		IdentityPSK:   iPSK,
		Users:         users,
		MaxTimeDiff:   maxDiff,
		PaddingScheme: sc,
		Replay:        vcrypto.NewReplayFilter(maxDiff*2, vcrypto.DefaultReplayMaxEntries),
		CloseStrategy: cs,
	}, nil
}

func (c *ClientConfig) ParseKeys() (*ecdh.PublicKey, [vcrypto.PSKSize]byte, [vcrypto.PSKSize]byte, vcrypto.CipherID, *padding.Scheme, error) {
	var iPSK, uPSK [vcrypto.PSKSize]byte
	pubBytes, err := vcrypto.DecodeKey(c.ServerPublicKey, vcrypto.X25519Size)
	if err != nil {
		return nil, iPSK, uPSK, 0, nil, fmt.Errorf("server_public_key: %w", err)
	}
	pub, err := vcrypto.ParseX25519Public(pubBytes)
	if err != nil {
		return nil, iPSK, uPSK, 0, nil, fmt.Errorf("server_public_key: %w", err)
	}
	uBytes, err := vcrypto.DecodeKey(c.UserPSK, vcrypto.PSKSize)
	if err != nil {
		return nil, iPSK, uPSK, 0, nil, fmt.Errorf("user_psk: %w", err)
	}
	copy(uPSK[:], uBytes)
	vcrypto.Zeroize(uBytes)
	if strings.TrimSpace(c.IdentityPSK) == "" {
		iPSK = uPSK
	} else {
		iBytes, err := vcrypto.DecodeKey(c.IdentityPSK, vcrypto.PSKSize)
		if err != nil {
			return nil, iPSK, uPSK, 0, nil, fmt.Errorf("identity_psk: %w", err)
		}
		copy(iPSK[:], iBytes)
		vcrypto.Zeroize(iBytes)
	}
	cid, err := vcrypto.ParseCipherID(c.Cipher)
	if err != nil {
		return nil, iPSK, uPSK, 0, nil, err
	}
	sc, err := padding.Preset(c.Padding)
	if err != nil {
		return nil, iPSK, uPSK, 0, nil, err
	}
	return pub, iPSK, uPSK, cid, sc, nil
}

// ToURI formats a shareable veil22:// connection link.
func (c *ClientConfig) ToURI(remark string) string {
	q := url.Values{}
	mode := c.Mode
	if mode == "" {
		mode = ModePhantomTLS
	}
	q.Set("mode", mode)
	q.Set("pub", c.ServerPublicKey)
	if c.IdentityPSK != "" && c.IdentityPSK != c.UserPSK {
		q.Set("ipsk", c.IdentityPSK)
	}
	if c.SNI != "" {
		q.Set("sni", c.SNI)
	}
	if c.Fingerprint != "" {
		q.Set("fp", c.Fingerprint)
	}
	if c.Cipher != "" {
		q.Set("cipher", c.Cipher)
	}
	if BoolDefault(c.PQ, true) {
		q.Set("pq", "1")
	} else {
		q.Set("pq", "0")
	}
	if c.Padding != "" && !strings.Contains(c.Padding, "\n") {
		q.Set("pad", c.Padding)
	}
	if c.PoolConnections > 1 {
		q.Set("conns", fmt.Sprintf("%d", c.PoolConnections))
	}
	u := &url.URL{
		Scheme:   "veil22",
		User:     url.User(c.UserPSK),
		Host:     c.Server,
		RawQuery: q.Encode(),
		Fragment: remark,
	}
	return u.String()
}

// ParseURI parses a veil22:// URI into a ClientConfig.
func ParseURI(raw string) (*ClientConfig, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(u.Scheme, "veil22") {
		return nil, fmt.Errorf("unexpected URI scheme %q (expected veil22)", u.Scheme)
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("URI missing user PSK")
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return nil, fmt.Errorf("URI server must be host:port (got %q)", u.Host)
	}
	pNum, err := strconv.Atoi(portStr)
	if err != nil || pNum < 1 || pNum > 65535 {
		return nil, fmt.Errorf("URI invalid port %q", portStr)
	}
	q := u.Query()
	pqStr := strings.ToLower(strings.TrimSpace(q.Get("pq")))
	pq := pqStr != "0" && pqStr != "false"
	mode := strings.TrimSpace(q.Get("mode"))
	if mode == "" {
		mode = ModePhantomTLS
	}
	if mode != ModePhantomTLS && mode != ModeDirectAEAD {
		return nil, fmt.Errorf("unsupported mode %q (expected %s or %s)", mode, ModePhantomTLS, ModeDirectAEAD)
	}
	var conns int
	if cs := strings.TrimSpace(q.Get("conns")); cs != "" {
		n, perr := strconv.Atoi(cs)
		if perr != nil || n < 1 || n > 16 {
			return nil, fmt.Errorf("invalid conns %q (expected 1-16)", cs)
		}
		conns = n
	}
	return &ClientConfig{
		Listen:          "127.0.0.1:1080",
		Server:          u.Host,
		Mode:            mode,
		ServerPublicKey: q.Get("pub"),
		IdentityPSK:     q.Get("ipsk"),
		UserPSK:         u.User.Username(),
		SNI:             q.Get("sni"),
		Fingerprint:     q.Get("fp"),
		Cipher:          q.Get("cipher"),
		PQ:              &pq,
		Padding:         q.Get("pad"),
		PoolConnections: conns,
	}, nil
}
