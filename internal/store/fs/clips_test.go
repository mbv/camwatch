package fs

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSweepRemovesOnlyOldRegularFiles(t *testing.T) {
	dir := t.TempDir()
	cs := New(dir)

	oldFile := filepath.Join(dir, "old.mp4")
	newFile := filepath.Join(dir, "new.mp4")
	subDir := filepath.Join(dir, "subdir")

	if err := os.WriteFile(oldFile, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newFile, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}

	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(oldFile, past, past); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(subDir, past, past); err != nil {
		t.Fatal(err)
	}

	removed, err := cs.Sweep(24 * time.Hour)
	if err != nil {
		t.Fatalf("Sweep returned error: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed=%d, want 1", removed)
	}
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatalf("expected old file removed, stat err=%v", err)
	}
	if _, err := os.Stat(newFile); err != nil {
		t.Fatalf("expected new file kept, stat err=%v", err)
	}
	if _, err := os.Stat(subDir); err != nil {
		t.Fatalf("expected subdir kept, stat err=%v", err)
	}
}

func TestSweepMissingDirReturnsZero(t *testing.T) {
	cs := New(filepath.Join(t.TempDir(), "does-not-exist"))
	removed, err := cs.Sweep(24 * time.Hour)
	if err != nil || removed != 0 {
		t.Fatalf("got removed=%d err=%v, want 0 nil", removed, err)
	}
}
