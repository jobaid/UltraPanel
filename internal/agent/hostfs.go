package agent

import (
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sync"
)

// HostFS writes root-owned host configuration (web servers, Quadlet units, certificates).
// It is never used for paths inside a tenant's home: those are touched only through
// commands that run as the tenant (runuser), so a tenant's symlinks can't redirect them.
type HostFS interface {
	ReadFile(path string) ([]byte, error)
	// WriteFile replaces path atomically; parent directories are created 0755 root.
	WriteFile(path string, data []byte, mode fs.FileMode) error
	RemoveAll(path string) error
	Exists(path string) bool
	// Glob lists files whose names match a filepath.Match pattern, for tidying up.
	Glob(pattern string) ([]string, error)
}

// tmpPrefix starts the names of files that are still being written.
const tmpPrefix = ".op-"

// RealFS writes to the local filesystem.
type RealFS struct{}

func (RealFS) ReadFile(p string) ([]byte, error) { return os.ReadFile(p) }

func (RealFS) WriteFile(p string, data []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), tmpPrefix+"*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return err
	}
	// The new name has to survive a power cut too. Not every system can sync a folder.
	if d, err := os.Open(filepath.Dir(p)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// writeState writes one of the agent's own files. Flushed to disk before it takes the old
// one's place: after a power cut an empty file would keep the agent from starting.
func writeState(p string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return RealFS{}.WriteFile(p, data, 0o600)
}

func (RealFS) RemoveAll(p string) error { return os.RemoveAll(p) }

func (RealFS) Exists(p string) bool { _, err := os.Stat(p); return err == nil }

func (RealFS) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }

// DryFS records writes in memory and logs them; nothing on disk changes.
type DryFS struct {
	Log   *slog.Logger
	mu    sync.Mutex
	Files map[string][]byte
}

func (d *DryFS) ReadFile(p string) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if b, ok := d.Files[p]; ok {
		return b, nil
	}
	return nil, fs.ErrNotExist
}

func (d *DryFS) WriteFile(p string, data []byte, _ fs.FileMode) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.Files == nil {
		d.Files = map[string][]byte{}
	}
	d.Files[p] = append([]byte(nil), data...)
	if d.Log != nil {
		d.Log.Info("dry-run write", "path", p, "bytes", len(data))
	}
	return nil
}

func (d *DryFS) RemoveAll(p string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k := range d.Files {
		if k == p || (len(k) > len(p) && k[:len(p)+1] == p+"/") {
			delete(d.Files, k)
		}
	}
	if d.Log != nil {
		d.Log.Info("dry-run remove", "path", p)
	}
	return nil
}

func (d *DryFS) Exists(p string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.Files[p]
	return ok
}

func (d *DryFS) Glob(pattern string) (out []string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for f := range d.Files {
		if ok, err := path.Match(pattern, f); err != nil {
			return nil, err
		} else if ok {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out, nil
}
