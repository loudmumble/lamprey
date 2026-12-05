package carve

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFilesBlocksSymlinkOverwrite(t *testing.T) {
	tmp := t.TempDir()
	outDir := filepath.Join(tmp, "carved")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("ORIGINAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Pre-plant a symlink at artifact_000.dat pointing outside outDir
	link := filepath.Join(outDir, "artifact_000.dat")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}

	if _, err := WriteFiles(outDir, []File{{ContentType: "text/plain", Data: []byte("OVERWRITTEN")}}); err == nil {
		t.Fatal("expected WriteFiles to fail on pre-planted symlink")
	}
	got, _ := os.ReadFile(victim)
	if string(got) != "ORIGINAL" {
		t.Fatalf("symlink target was overwritten! got %q", string(got))
	}
}
