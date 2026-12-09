package config

import (
	"math"
	"testing"

	vcrypto "veil22/pkg/crypto"
)

func TestParseURIValidation(t *testing.T) {
	bad := []string{
		"veil22://abc@1.2.3.4:443?mode=bogus&pub=xyz",
		"veil22://abc@example.com?mode=direct-aead&pub=xyz",
		"veil22://abc@1.2.3.4:443?mode=direct-aead&pub=xyz&conns=-3",
		"veil22://abc@1.2.3.4:443?mode=direct-aead&pub=xyz&conns=999",
		"veil22://abc@1.2.3.4:443?mode=direct-aead&pub=xyz&conns=2abc",
	}
	for _, u := range bad {
		if cc, err := ParseURI(u); err == nil {
			t.Fatalf("ParseURI(%q) unexpectedly accepted: %+v", u, cc)
		}
	}
}

func TestBuildKeysRejectsDuplicateUserID(t *testing.T) {
	priv, _ := vcrypto.GenerateX25519()
	psk, _ := vcrypto.GeneratePSK()
	sc := &ServerConfig{
		Mode:        ModeDirectAEAD,
		PrivateKey:  vcrypto.EncodeKey(priv.Bytes()),
		IdentityPSK: vcrypto.EncodeKey(psk[:]),
		Users: []UserConfig{
			{Name: "alice", PSK: vcrypto.EncodeKey(psk[:])},
			{Name: "bob", PSK: vcrypto.EncodeKey(psk[:])},
		},
	}
	if _, _, _, _, err := sc.BuildKeys(); err == nil {
		t.Fatal("BuildKeys silently overwrote duplicate user PSK/UserID")
	}
}

func TestBuildDirectConfigMaxTimeDiffOverflow(t *testing.T) {
	priv, _ := vcrypto.GenerateX25519()
	psk, _ := vcrypto.GeneratePSK()
	sc := &ServerConfig{
		Mode:           ModeDirectAEAD,
		PrivateKey:     vcrypto.EncodeKey(priv.Bytes()),
		IdentityPSK:    vcrypto.EncodeKey(psk[:]),
		MaxTimeDiffSec: math.MaxInt / 2,
	}
	dc, err := sc.BuildDirectConfig()
	if err == nil && dc.MaxTimeDiff <= 0 {
		t.Fatalf("MaxTimeDiffSec overflowed to non-positive duration: %v", dc.MaxTimeDiff)
	}
}
