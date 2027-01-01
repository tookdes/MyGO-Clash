package cloudsync

import (
	"context"
	"errors"
	"fmt"
)

// A KeepBoth copy is a local write made before the manifest commit. Remember
// it across conditional retries and failed syncs (even after restarting).
type pendingCopy struct {
	Path       string `json:"path"`
	RemoteHash string `json:"remoteHash"`
	CopyHash   string `json:"copyHash,omitempty"`
}

// Stage the copies first, then plan again from a real snapshot. In particular
// profiles/order and the frozen copy's metadata must be sent in the same
// manifest as the local winner, not by a second sync after overwriting it.
func (e *Engine) prepareCopies(ctx context.Context, steps []step, local map[string]Item) (bool, error) {
	created := false
	for _, s := range steps {
		if s.act != actCopy {
			continue
		}
		if cp, ok := e.State.PendingCopies[s.path]; ok && cp.RemoteHash == s.remote.Hash {
			if it, exists := local[cp.Path]; exists && (cp.CopyHash != "" || e.Keys.Hash(it.Data) == cp.RemoteHash) {
				continue
			}
			// Snapshot failed before we could record the transformed bytes.
			// Ask the source to verify/reuse its deterministic copy again.
		}
		data := s.copyData
		if data == nil {
			var err error
			data, err = e.download(ctx, *s.remote)
			if err != nil {
				return false, err
			}
		}
		p, err := e.Source.KeepBoth(ctx, s.path, data, e.deviceName(s.remote.Device))
		if err != nil {
			return false, err
		}
		if p == "" || p == s.path {
			return false, errors.New("invalid conflict copy path")
		}
		if e.State.PendingCopies == nil {
			e.State.PendingCopies = map[string]pendingCopy{}
		}
		e.State.PendingCopies[s.path] = pendingCopy{Path: p, RemoteHash: s.remote.Hash}
		created = true
	}
	return created, nil
}

func (e *Engine) checkCopies(steps []step, hashes map[string]string, rep *Report) error {
	for _, s := range steps {
		if s.act != actCopy {
			continue
		}
		cp := e.State.PendingCopies[s.path]
		hash := hashes[cp.Path]
		if cp.RemoteHash != s.remote.Hash || hash == "" || (cp.CopyHash != "" && hash != cp.CopyHash) ||
			(e.Wanted != nil && !e.Wanted(cp.Path)) {
			return fmt.Errorf("conflict copy for %s is missing or changed", s.path)
		}
		if r, ok := e.cur.Entries[cp.Path]; ok && (r.Deleted || r.Hash != hash) {
			return errors.New("conflict copy path already in use on the server")
		}
		cp.CopyHash = hash
		e.State.PendingCopies[s.path] = cp
		rep.Copies = append(rep.Copies, cp.Path)
	}
	return nil
}
