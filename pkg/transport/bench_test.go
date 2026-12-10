package transport

import (
	"context"
	"net"
	"testing"

	vcrypto "veil22/pkg/crypto"
	"veil22/pkg/padding"
)

func tcpBenchPair(b *testing.B) (net.Conn, net.Conn) {
	b.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	c2 := <-ch
	return c1, c2
}

func BenchmarkRecordConn16K_TLS13(b *testing.B) {
	c1, c2 := tcpBenchPair(b)
	defer c1.Close()
	defer c2.Close()
	keys, _ := vcrypto.DeriveSessionKeys(vcrypto.CipherAES256GCM, make([]byte, 32), nil, make([]byte, 32), make([]byte, 32), make([]byte, 32), make([]byte, 32))
	rc1, _ := NewRecordConn(c1, FramingTLS13, keys, true)
	rc2, _ := NewRecordConn(c2, FramingTLS13, keys, false)

	done := make(chan int, 1)
	pt := make([]byte, 16000)
	go func() {
		defer rc2.Close()
		scratch := make([]byte, MaxRecordPlaintext+64)
		for i := 0; i < b.N; i++ {
			record, err := rc2.ReadRecordInto(scratch)
			if err != nil || len(record) != len(pt) {
				done <- i
				return
			}
		}
		done <- b.N
	}()
	b.SetBytes(int64(len(pt)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := rc1.WriteRecord(pt); err != nil {
			b.Fatal(err)
		}
	}
	got := <-done
	b.StopTimer()
	_ = rc1.Close()
	if got != b.N {
		b.Fatalf("delivered %d of %d full records", got, b.N)
	}
}

func BenchmarkDirectHandshakePQ(b *testing.B) {
	priv, _ := vcrypto.GenerateX25519()
	psk, _ := vcrypto.GeneratePSK()
	u := NewUserEntry("bench", psk)
	sc, _ := padding.Preset("off")
	srvCfg := &DirectServerConfig{
		PrivateKey:    priv,
		IdentityPSK:   psk,
		Users:         map[[vcrypto.UserIDSize]byte]UserEntry{u.ID: u},
		PaddingScheme: sc,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				rc, _, err := AcceptDirect(conn, srvCfg)
				if err == nil {
					_ = rc.Close()
				}
			}(c)
		}
	}()
	cliCfg := &DirectClientConfig{
		ServerAddr:      ln.Addr().String(),
		ServerPublicKey: priv.PublicKey(),
		IdentityPSK:     psk,
		UserPSK:         psk,
		CipherID:        vcrypto.CipherAES256GCM,
		EnablePQ:        true,
		PaddingScheme:   sc,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rc, _, err := DialDirect(context.Background(), cliCfg)
		if err != nil {
			b.Fatal(err)
		}
		_ = rc.Close()
	}
}
