package model

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestConfigSaveReplacesInodeAndTightensExistingConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	cfg := validRemoteEditBase()
	cfg.filePath = path
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	var loaded AgentConfig
	if err := loaded.Read(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && before.Mode().Perm() != 0600 {
		t.Error("startup retained public credentials")
	}
	loaded.ClientSecret = "new-secret"
	if err := loaded.Save(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Error("save modified the original inode")
	}
	var restored AgentConfig
	if err := restored.Read(path); err != nil || restored.ClientSecret != loaded.ClientSecret {
		t.Fatalf("save did not round trip: %v", err)
	}
}
func TestRemoteConfigEndpointValidation(t *testing.T) {
	for _, address := range []string{"dashboard.example", "host:0", "host:65536", "host:wrong", "[::1]"} {
		cfg := validRemoteEditBase()
		cfg.Server = address
		if ValidateConfig(&cfg, true) == nil {
			t.Errorf("accepted server %q", address)
		}
		cfg = validRemoteEditBase()
		cfg.DNS = []string{address}
		if ValidateConfig(&cfg, true) == nil {
			t.Errorf("accepted DNS %q", address)
		}
	}
	for _, address := range []string{"dashboard.example:443", "[::1]:5555", "dns:///dashboard.example:443"} {
		cfg := validRemoteEditBase()
		cfg.Server = address
		if err := ValidateConfig(&cfg, true); err != nil {
			t.Errorf("rejected %s: %v", address, err)
		}
	}
}
