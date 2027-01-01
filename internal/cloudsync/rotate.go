package cloudsync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/mygo-clash/mygo-clash/internal/webdav"
)

// Rotate replaces the vault's data key and passphrase, and removes the
// devices given (with the paths given, as RemoveDevice does). Everything on
// the server is encrypted again under the new key; the devices that stay
// find the new key sealed to their identity in vault.json and follow at
// their next sync, while a removed device, and anyone with only the old
// passphrase, can no longer read what the vault holds from now on.
//
// A device that never published its identity (an older version) needs
// the new passphrase to follow.
//
// Stage the new envelope, commit manifest.bin, then promote the envelope.
// ReadVault can finish an interrupted promotion from any device.
// Backups are encrypted again last: a failure there is returned with the
// new keys, which are in place by then.
func (e *Engine) Rotate(ctx context.Context, passphrase string, remove []string, paths []string) (*Keys, error) {
	if e.Keys.Plain() {
		return nil, ErrPlain
	}
	rm, err := e.fetchManifest(ctx)
	if err != nil {
		return nil, err
	}
	if !rm.exists {
		return nil, errors.New("the vault has no manifest yet: sync first")
	}
	if err := e.checkRevision(rm); err != nil {
		return nil, err
	}
	if rm.m.KeyID != e.Keys.ID {
		return nil, errors.New("sync first: the vault's key changed")
	}
	oldVault, _, err := e.Client.GetLimited(ctx, e.p("vault.json"), maxVaultBytes)
	if err != nil {
		return nil, err
	}
	var original vaultRecord
	if err := json.Unmarshal(oldVault, &original); err != nil {
		return nil, err
	}
	if original.Pending != nil {
		if _, err := ReadVault(ctx, e.Client, e.Dir); err != nil {
			return nil, err
		}
		return nil, errors.New("previous rotation recovered: sync before rotating again")
	}
	meta := original.VaultMeta
	if meta.KeyID != e.Keys.ID {
		return nil, errors.New("the vault on the server has another key")
	}
	meta2, keys2, err := NewVault(passphrase)
	if err != nil {
		return nil, err
	}
	meta2.Created = meta.Created

	next := rm.m.clone()
	e.removeFrom(&next, remove, paths)
	// Every object again, under the new key.
	var toRotate []Entry
	seen := map[string]bool{}
	for _, p := range slices.Sorted(maps.Keys(next.Entries)) {
		en := next.Entries[p]
		if en.Deleted || en.Hash == "" || seen[en.Hash] {
			continue
		}
		seen[en.Hash] = true
		toRotate = append(toRotate, en)
	}
	// A sibling error cancels reads and queued work, never an in-flight
	// PUT. In particular a truncated backup could replace the only copy.
	writeCtx := ctx
	newHashes := make([]string, len(toRotate))
	if err := runParallel(ctx, e.concurrency(), len(toRotate), func(ctx context.Context, i int) error {
		en := toRotate[i]
		data, err := e.download(ctx, en)
		if err != nil {
			return err
		}
		h2 := keys2.Hash(data)
		sealed, err := keys2.Seal(data, h2)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := e.Client.Put(writeCtx, e.p("objects", h2+".bin"), sealed, webdav.Condition{IfNoneMatch: true}); err != nil {
			return err
		}
		newHashes[i] = h2
		return nil
	}); err != nil {
		return nil, err
	}
	renamed := make(map[string]string, len(toRotate))
	for i, en := range toRotate {
		renamed[en.Hash] = newHashes[i]
	}
	for p, en := range next.Entries {
		if en.Deleted || en.Hash == "" {
			continue
		}
		en.Hash = renamed[en.Hash]
		next.Entries[p] = en
	}
	now := e.now().UTC()
	next.KeyID, next.PrevKeyID = keys2.ID, e.Keys.ID
	next.Seq++
	next.Updated, next.Writer = now, e.State.DeviceID
	next.addActivity(Activity{At: now, Device: e.State.DeviceID, Kind: "rotate", Detail: fmt.Sprint(len(remove))})

	meta2.Removed = append(slices.Clone(meta.Removed), remove...)
	if n := len(meta2.Removed) - 200; n > 0 {
		meta2.Removed = meta2.Removed[n:]
	}
	meta2.Members = map[string][]byte{}
	for id, d := range next.Devices {
		if len(d.PubKey) == 0 {
			continue
		}
		sealed, err := SealTo(d.PubKey, keys2.data)
		if err != nil {
			continue // a damaged key: that device needs the passphrase
		}
		meta2.Members[id] = sealed
	}
	if e.Identity != nil {
		// This device, whether or not its key was published yet: should
		// keeping the new key here fail, the next sync finds it there.
		if sealed, err := SealTo(e.Identity.Public(), keys2.data); err == nil {
			meta2.Members[e.State.DeviceID] = sealed
		}
	}
	if err := e.writeRotated(ctx, rm, next, keys2, oldVault, meta, meta2); err != nil {
		return nil, err
	}

	// The new key is in place: carry the base over (see adopt).
	base := map[string]Entry{}
	for p, b := range e.State.Base {
		if !b.Deleted {
			if h2, ok := renamed[b.Hash]; ok {
				b.Hash = h2
			} else if data := e.State.BaseData[p]; data != nil && e.Keys.Hash(data) == b.Hash {
				b.Hash = keys2.Hash(data)
			} else {
				b.Hash = "changed"
			}
		}
		base[p] = b
	}
	old := e.Keys
	if e.OnKeys != nil {
		if err := e.OnKeys(keys2); err != nil {
			return keys2, err
		}
	}
	e.Keys, e.State.Base, e.State.KeyID = keys2, base, keys2.ID
	e.cur = next
	mirrorErr := e.applyRemovedUsage(ctx, next, nil, nil)

	// A local mirror failure must not skip re-encrypting backups.
	list, err := (&Engine{Client: e.Client, Dir: e.Dir, Keys: old}).ListBackups(ctx)
	if err != nil {
		return keys2, errors.Join(mirrorErr, fmt.Errorf("the key was replaced, but the backups could not be listed: %w", err))
	}
	// Each worker has its own slot. A canceled or never-started item must
	// not be reported as successfully rotated after the new key is in place.
	finished := make([]bool, len(list))
	backupErrs := make([]error, len(list))
	runErr := runParallel(ctx, e.concurrency(), len(list), func(ctx context.Context, i int) error {
		b := list[i]
		data, tag, err := e.Client.Get(ctx, e.p("backups", b.Name))
		if err == nil {
			var plain []byte
			plain, err = old.Open(data, "backup/"+b.Name)
			if err != nil {
				finished[i] = true // already unreadable under the previous key
				return nil
			}
			var sealed []byte
			sealed, err = keys2.Seal(plain, "backup/"+b.Name)
			if err == nil && webdav.StrongETag(tag) == "" {
				var current []byte
				current, _, err = e.Client.Get(ctx, e.p("backups", b.Name))
				if err == nil && !bytes.Equal(data, current) {
					err = webdav.ErrPrecondition
				}
			}
			if err == nil {
				if err := ctx.Err(); err != nil {
					return err
				}
				_, err = e.Client.Put(writeCtx, e.p("backups", b.Name), sealed, webdav.Condition{IfMatch: webdav.StrongETag(tag)})
			}
		}
		if err != nil {
			var limitErr *webdav.LimitError
			if errors.As(err, &limitErr) {
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			backupErrs[i] = err
		} else {
			finished[i] = true
		}
		return nil
	})
	var errs []error
	for _, err := range backupErrs {
		if err != nil {
			errs = append(errs, err)
		}
	}
	if runErr != nil {
		errs = append(errs, runErr)
	}
	if len(errs) > 0 {
		remaining := 0
		for _, done := range finished {
			if !done {
				remaining++
			}
		}
		return keys2, errors.Join(mirrorErr, fmt.Errorf("the key was replaced, but %d backups could not be encrypted again: %w", remaining, errors.Join(errs...)))
	}
	return keys2, mirrorErr
}

// writeRotated writes the manifest sealed under the new keys if the server
// still has the one that was read.
func (e *Engine) writeRotated(ctx context.Context, rm remoteManifest, next Manifest, keys *Keys, oldVault []byte, meta, meta2 VaultMeta) error {
	sealed, err := keys.SealJSON(next, "manifest")
	if err != nil {
		return err
	}
	l, err := e.lock(ctx)
	if err != nil {
		return err
	}
	defer l.release()
	ctx = l.ctx
	cur, err := e.fetchManifest(ctx)
	if err != nil {
		return err
	}
	if !cur.exists || cur.digest != rm.digest {
		return webdav.ErrPrecondition
	}
	digest := sha256.Sum256(sealed)
	stage, _ := json.MarshalIndent(vaultRecord{meta, &rotation{Next: meta2, Manifest: digest, Previous: rm.digest}}, "", "  ")
	if err := e.replaceVault(l, oldVault, stage); err != nil {
		return err
	}
	if webdav.StrongETag(cur.etag) == "" {
		// Staging may have taken multiple round trips. Check immediately
		// before the unconditional PUT, including against legacy writers.
		cur, err = e.fetchManifest(ctx)
		if err != nil {
			return err
		}
		if !cur.exists || cur.digest != rm.digest {
			return webdav.ErrPrecondition
		}
	}
	if err := l.check(); err != nil {
		return err
	}
	_, putErr := e.Client.Put(ctx, e.p(manifestFile), sealed, webdav.Condition{IfMatch: webdav.StrongETag(cur.etag)})
	body, _, err := e.Client.Get(ctx, e.p(manifestFile))
	if err != nil && ctx.Err() == nil && e.Client.RetryAt().IsZero() {
		body, _, err = e.Client.Get(ctx, e.p(manifestFile))
	}
	if err != nil {
		return errors.Join(putErr, err)
	}
	if !bytes.Equal(body, sealed) {
		return errors.Join(putErr, webdav.ErrPrecondition)
	}
	out, _ := json.MarshalIndent(meta2, "", "  ")
	if err := e.replaceVault(l, stage, out); err != nil {
		return err
	}
	e.remember(next.Seq, digest)
	return nil
}

// Rejoin opens the vault with its passphrase after another device replaced
// its key without leaving a copy for this one, and carries the state over.
func (e *Engine) Rejoin(ctx context.Context, passphrase string) (*Keys, error) {
	meta, err := ReadVault(ctx, e.Client, e.Dir)
	if err != nil {
		return nil, err
	}
	if meta.Plain() != e.Keys.Plain() {
		return nil, errors.New("vault encryption mode changed")
	}
	keys, err := meta.Open(passphrase)
	if err != nil {
		return nil, err
	}
	if keys.ID == e.Keys.ID {
		return keys, nil
	}
	local, err := e.Source.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	return keys, e.adoptVerified(ctx, keys, local)
}
