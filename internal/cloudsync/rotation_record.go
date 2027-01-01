package cloudsync

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/mygo-clash/mygo-clash/internal/webdav"
)

// Stage both v1 envelopes, never wrapping the new key with the old one.
// The old envelope stays at top level for older clients until promotion.
// The exact manifest ciphertext is the commit point, even on a lost reply.
type vaultRecord struct {
	VaultMeta
	Pending *rotation `json:"pendingRotation,omitempty"`
}

type rotation struct {
	Next     VaultMeta         `json:"next"`
	Manifest [sha256.Size]byte `json:"manifest"`
	// Only an exact match proves the staged PUT did not take effect.
	Previous [sha256.Size]byte `json:"previous"`
}

func vaultEngine(c *webdav.Client, dir string) *Engine {
	return &Engine{Client: c, Dir: dir, State: &State{DeviceID: "vault"}}
}

// Call under the vault lease, including when only weak tags are available.
func (e *Engine) replaceVault(l *heldLease, before, after []byte) error {
	ctx := l.ctx
	if len(after) > maxVaultBytes {
		return errors.New("vault metadata too large")
	}
	p := e.p("vault.json")
	cur, tag, err := e.Client.GetLimited(ctx, p, maxVaultBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(cur, before) {
		return webdav.ErrPrecondition
	}
	if err := l.check(); err != nil {
		return err
	}
	if _, err := e.Client.Put(ctx, p, after, webdav.Condition{IfMatch: webdav.StrongETag(tag)}); err != nil {
		return err
	}
	got, _, err := e.Client.GetLimited(ctx, p, maxVaultBytes)
	if err == nil && !bytes.Equal(got, after) {
		return webdav.ErrPrecondition
	}
	return err
}

// Resolve a pending commit under the same lease as Rotate. Never publish
// the new key to writers before promotion, or they could change the digest.
// An unrelated manifest or a read error never triggers a rollback PUT.
func (e *Engine) lockedVault(l *heldLease) (VaultMeta, []byte, error) {
	ctx := l.ctx
	data, _, err := e.Client.GetLimited(ctx, e.p("vault.json"), maxVaultBytes)
	if err != nil {
		return VaultMeta{}, nil, err
	}
	var v vaultRecord
	if err := json.Unmarshal(data, &v); err != nil {
		return VaultMeta{}, nil, err
	}
	if v.Pending != nil {
		if v.Format != vaultFormat || v.Version != 1 || v.KeyID == "" || v.Pending.Next.Format != vaultFormat || v.Pending.Next.Version != 1 || v.Pending.Next.KeyID == "" || v.Pending.Next.KeyID == v.KeyID {
			return VaultMeta{}, nil, errors.New("invalid pending vault rotation")
		}
		body, _, err := e.Client.Get(ctx, e.p(manifestFile))
		if errors.Is(err, webdav.ErrNotFound) {
			return VaultMeta{}, nil, errors.New("pending vault rotation: restore the missing manifest before syncing")
		}
		if err != nil {
			return VaultMeta{}, nil, err
		}
		switch sha256.Sum256(body) {
		case v.Pending.Manifest:
			v.VaultMeta = v.Pending.Next
		case v.Pending.Previous:
			// The old manifest is intact; discard only the uncommitted stage.
		default:
			return VaultMeta{}, nil, errors.New("pending vault rotation: unrecognized manifest")
		}
		out, _ := json.MarshalIndent(v.VaultMeta, "", "  ")
		if err := e.replaceVault(l, data, out); err != nil {
			return VaultMeta{}, nil, err
		}
		return v.VaultMeta, out, nil
	}
	return v.VaultMeta, data, nil
}
