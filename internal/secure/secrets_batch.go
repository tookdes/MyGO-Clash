package secure

import (
	"encoding/json"
	"maps"
)

// SetBatch publishes related secrets together, both in memory and in the
// sealed file. A failed write leaves the entire previous snapshot intact.
func (s *Secrets) SetBatch(changes map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := maps.Clone(s.values)
	if next == nil {
		next = make(map[string]string)
	}
	for k, v := range changes {
		if v == "" {
			delete(next, k)
		} else {
			next[k] = v
		}
	}
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := s.sealer.WriteFile(s.path, data, secretsLabel); err != nil {
		return err
	}
	s.values = next
	return nil
}

// Snapshot returns only the named entries from the same generation.
func (s *Secrets) Snapshot(names ...string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	values := make(map[string]string, len(names))
	for _, name := range names {
		values[name] = s.values[name]
	}
	return values
}
