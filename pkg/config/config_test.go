package config

import (
	"testing"

	vcrypto "veil22/pkg/crypto"
)

func TestURIRoundtripSingleAndMultiUser(t *testing.T) {
	priv, _ := vcrypto.GenerateX25519()
	iPSK, _ := vcrypto.GeneratePSK()
	uPSK, _ := vcrypto.GeneratePSK()
	pq := true

	cc := &ClientConfig{
		Server:          "1.2.3.4:443",
		Mode:            ModePhantomTLS,
		ServerPublicKey: vcrypto.EncodeKey(priv.PublicKey().Bytes()),
		IdentityPSK:     vcrypto.EncodeKey(iPSK[:]),
		UserPSK:         vcrypto.EncodeKey(uPSK[:]),
		SNI:             "www.microsoft.com",
		Fingerprint:     "chrome",
		Cipher:          "aes-256-gcm",
		PQ:              &pq,
		Padding:         "strict",
	}
	uri := cc.ToURI("MyNode")
	parsed, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if parsed.Server != cc.Server || parsed.SNI != cc.SNI || parsed.IdentityPSK != cc.IdentityPSK || parsed.UserPSK != cc.UserPSK || parsed.Padding != "strict" || !BoolDefault(parsed.PQ, false) {
		t.Fatalf("URI mismatch: %+v vs %+v", parsed, cc)
	}
	if _, _, _, _, _, err := parsed.ParseKeys(); err != nil {
		t.Fatalf("ParseKeys: %v", err)
	}

	// Single-user URI omits ipsk and defaults IdentityPSK = UserPSK
	ccSingle := *cc
	ccSingle.IdentityPSK = ccSingle.UserPSK
	uriSingle := ccSingle.ToURI("Single")
	pSingle, err := ParseURI(uriSingle)
	if err != nil {
		t.Fatal(err)
	}
	if pSingle.IdentityPSK != "" {
		t.Fatalf("expected omitted ipsk in single-user URI, got %q", pSingle.IdentityPSK)
	}
	_, ip, up, _, _, err := pSingle.ParseKeys()
	if err != nil || ip != up {
		t.Fatalf("expected ip == up in single-user mode: err=%v", err)
	}
}
