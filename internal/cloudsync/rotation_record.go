package cloudsync

import (
	"bytes"
	"context"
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
}

func vaultEngine(c *webdav.Client, dir string) *Engine {
	return &Engine{Client: c, Dir: dir, State: &State{DeviceID: "vault"}}
}

// Call under the vault lease, including when only weak tags are available.
func (e *Engine) replaceVault(ctx context.Context, before, after []byte) error {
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
func (e *Engine) lockedVault(ctx context.Context) (VaultMeta, []byte, error) {
	data, _, err := e.Client.GetLimited(ctx, e.p("vault.json"), maxVaultBytes)
	if err != nil {
		return VaultMeta{}, nil, err
	}
	var v vaultRecord
	if err := json.Unmarshal(data, &v); err != nil {
		return VaultMeta{}, nil, err
	}
	if v.Pending != nil {
		body, _, err := e.Client.Get(ctx, e.p(manifestFile))
		if err != nil {
			return VaultMeta{}, nil, err
		}
		if sha256.Sum256(body) == v.Pending.Manifest {
			out, _ := json.MarshalIndent(v.Pending.Next, "", "  ")
			if err := e.replaceVault(ctx, data, out); err != nil {
				return VaultMeta{}, nil, err
			}
			return v.Pending.Next, out, nil
		}
	}
	return v.VaultMeta, data, nil
}
