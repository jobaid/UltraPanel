package agent

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// SpecStore keeps the last applied spec of every resource on disk (agent state dir).
// Node-wide files, such as the OLS listener maps, are rendered from all stored specs,
// so they never depend on the order in which changes arrived.
type SpecStore struct {
	dir string
	mu  sync.Mutex
}

var reStoreName = regexp.MustCompile(`^[a-z_]+$|^[0-9a-f-]{36}$`)

func OpenSpecStore(dir string) (*SpecStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &SpecStore{dir: dir}, nil
}

func (s *SpecStore) path(kind, id string) (string, error) {
	if !reStoreName.MatchString(kind) || !reStoreName.MatchString(id) {
		return "", errors.New("agent: bad spec store key")
	}
	return filepath.Join(s.dir, kind, id+".json"), nil
}

func (s *SpecStore) Put(kind, id string, m proto.Message) error {
	p, err := s.path(kind, id)
	if err != nil {
		return err
	}
	b, err := protojson.Marshal(m)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Get loads a spec into m. It reports false if none is stored.
func (s *SpecStore) Get(kind, id string, m proto.Message) (bool, error) {
	p, err := s.path(kind, id)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, protojson.Unmarshal(b, m)
}

func (s *SpecStore) Delete(kind, id string) error {
	p, err := s.path(kind, id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// IDs lists the stored ids of a kind, sorted.
func (s *SpecStore) IDs(kind string) ([]string, error) {
	if !reStoreName.MatchString(kind) {
		return nil, errors.New("agent: bad spec store kind")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(filepath.Join(s.dir, kind))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		if id, ok := strings.CutSuffix(e.Name(), ".json"); ok && !e.IsDir() {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids, nil
}
