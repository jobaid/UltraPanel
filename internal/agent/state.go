package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// Applied is the agent's record of the last generation it converged for a resource.
type Applied struct {
	Generation int64 `json:"generation"`
	Deleted    bool  `json:"deleted,omitempty"`
}

// AppliedStore persists last-applied generations, so fencing survives restarts and the
// node can tell the master exactly what it has (ListApplied).
type AppliedStore struct {
	path string
	mu   sync.Mutex
	m    map[string]Applied // key: kind + "/" + id
}

func OpenAppliedStore(dir string) (*AppliedStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &AppliedStore{path: filepath.Join(dir, "applied.json"), m: map[string]Applied{}}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(b, &s.m)
}

func key(kind, id string) string { return kind + "/" + id }

func (s *AppliedStore) Get(kind, id string) (Applied, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.m[key(kind, id)]
	return a, ok
}

// Set records a converged generation and writes the file atomically.
func (s *AppliedStore) Set(kind, id string, a Applied) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, had := s.m[key(kind, id)]
	s.m[key(kind, id)] = a
	b, _ := json.MarshalIndent(s.m, "", " ")
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		s.restore(kind, id, prev, had)
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		s.restore(kind, id, prev, had)
		return err
	}
	return nil
}

func (s *AppliedStore) restore(kind, id string, prev Applied, had bool) {
	if had {
		s.m[key(kind, id)] = prev
	} else {
		delete(s.m, key(kind, id))
	}
}

// List returns id → Applied for one kind, sorted by id.
func (s *AppliedStore) List(kind string) []struct {
	ID string
	Applied
} {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []struct {
		ID string
		Applied
	}
	prefix := kind + "/"
	for k, v := range s.m {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			out = append(out, struct {
				ID string
				Applied
			}{k[len(prefix):], v})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
