package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionConsistency(t *testing.T) {
	root := filepath.Join("..", "..")
	checks := []struct {
		relPath string
		want    string
	}{
		{filepath.Join("clients", "macos", "Info.plist"), "<string>" + version + "</string>"},
		{filepath.Join("clients", "macos", "MainWindowView.swift"), "Veil22 v" + version},
		{filepath.Join("clients", "android", "AndroidManifest.xml"), `android:versionName="` + version + `"`},
		{filepath.Join("clients", "android", "src", "com", "veil22", "client", "NodeStore.java"), `root.put("version", "` + version + `")`},
	}

	for _, tc := range checks {
		p := filepath.Join(root, tc.relPath)
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", tc.relPath, err)
		}
		if !strings.Contains(string(data), tc.want) {
			t.Errorf("%s missing expected version marker %q (cmd/veil22 version=%q)", tc.relPath, tc.want, version)
		}
	}
}
