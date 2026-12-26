package fs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"camwatch/internal/domain"
)

type ClipStore struct {
	Dir string
}

func New(dir string) *ClipStore { return &ClipStore{Dir: dir} }

func (c *ClipStore) EnsureDir() error {
	return os.MkdirAll(c.Dir, 0o755)
}

// Sweep removes regular files in c.Dir older than maxAge.
func (c *ClipStore) Sweep(maxAge time.Duration) (int, error) {
	entries, err := os.ReadDir(c.Dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		if !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(c.Dir, entry.Name())); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

func (c *ClipStore) PathFor(ev domain.Event) string {
	ts := time.Unix(ev.SessionUnix(), 0).UTC().Format("20060102T150405Z")
	name := fmt.Sprintf("%s_%s_%s.mp4", ev.DID, ts, sanitize(ev.EventType))
	if ev.FileID != "" {
		name = fmt.Sprintf("%s_%s.mp4", ev.DID, sanitize(ev.FileID))
	}
	return filepath.Join(c.Dir, name)
}

func sanitize(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			b = append(b, c)
		case c == ':' || c == '/':
			b = append(b, '_')
		default:
			b = append(b, '_')
		}
	}
	if len(b) == 0 {
		return "clip"
	}
	return string(b)
}
