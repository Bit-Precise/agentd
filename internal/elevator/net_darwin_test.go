//go:build darwin

package elevator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDarwinSplitResolvers(t *testing.T) {
	dir := t.TempDir()
	written, err := writeDarwinSplitResolvers(dir, []string{"home.agent.ucas.cs.ac.cn.", "bad/path", "ucas.edu.cn", "ucas.edu.cn"})
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 2 {
		t.Fatalf("expected 2 valid resolver files, got %v", written)
	}
	for _, name := range []string{"home.agent.ucas.cs.ac.cn", "ucas.edu.cn"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "nameserver 198.18.0.2") {
			t.Fatalf("unexpected resolver content for %s: %s", name, b)
		}
	}
	// Pre-existing user file without agentd header must not be deleted.
	userFile := filepath.Join(dir, "custom.local")
	if err := os.WriteFile(userFile, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	removeDarwinSplitResolvers(append(written, userFile))
	if _, err := os.Stat(userFile); err != nil {
		t.Fatalf("user resolver file should be preserved: %v", err)
	}
	for _, p := range written {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("agentd resolver file %s should be removed", p)
		}
	}
}
