// Package cloudsync synchronizes the app's data between devices through a
// WebDAV server, end-to-end encrypted (see vault.go).
//
// # Layout on the server
//
//	<dir>/vault.json             the vault's key derivation and wrapped key, in the clear
//	<dir>/manifest.bin           the manifest, sealed: every path with its object and version
//	<dir>/objects/<hash>.bin     the contents, sealed, named by keyed hash
//	<dir>/backups/<time>-<device>.bin   full snapshots, sealed
//	<dir>/lock.json              a lease, for servers without ETags
//
// # Algorithm
//
// Each path (settings, the DNS override, each profile) has a version
// vector: a counter per device, incremented by the device that writes it.
// A device remembers the manifest of its last sync, the base. A sync
//
//  1. snapshots the local data and compares it with the base: local changes;
//  2. fetches the manifest and compares each path's vector with the base's:
//     remote changes;
//  3. pushes paths changed only here, pulls paths changed only there,
//     converges paths changed to the same content on both, and resolves
//     the rest: mergeable paths (settings) merge field by field against the
//     base, others follow the conflict policy (ask, newest, local, remote);
//  4. uploads new objects, then writes the manifest with If-Match on the
//     ETag it read (or under the lease), and verifies the write by reading
//     it back. A write that lost a race starts over from step 2;
//  5. applies the pulled data and records the new base.
package cloudsync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/webdav"
)

// VClock is a version vector.
type VClock map[string]uint64

// Equal reports whether two vectors are equal.
func (v VClock) Equal(o VClock) bool {
	for k, n := range v {
		if o[k] != n {
			return false
		}
	}
	for k, n := range o {
		if v[k] != n {
			return false
		}
	}
	return true
}

// Merge returns the element-wise maximum.
func (v VClock) Merge(o VClock) VClock {
	out := maps.Clone(v)
	if out == nil {
		out = VClock{}
	}
	for k, n := range o {
		if n > out[k] {
			out[k] = n
		}
	}
	return out
}

// Inc returns the vector with device's counter incremented.
func (v VClock) Inc(device string) VClock {
	out := maps.Clone(v)
	if out == nil {
		out = VClock{}
	}
	out[device]++
	return out
}

// Entry is a path of the manifest.
type Entry struct {
	Hash     string    `json:"hash,omitempty"`
	Size     int       `json:"size"`
	Modified time.Time `json:"modified"`
	Device   string    `json:"device"`
	Clock    VClock    `json:"clock"`
	Deleted  bool      `json:"deleted,omitempty"`
	// First ordinary sync that published this deletion with an identity.
	// Legacy entries and admin-only changes start unacknowledged.
	DeletedSeq uint64 `json:"deletedSeq,omitempty"`
	// Dedup is a retry hint on a published deletion. Only the writing
	// device can resume it, after rechecking both exact documents.
	Dedup *dedupReceipt `json:"dedup,omitempty"`
	// Label names the path for people, such as a profile's name.
	Label string `json:"label,omitempty"`
}

type dedupReceipt struct {
	LocalHash  string `json:"localHash"`
	Winner     string `json:"winner"`
	WinnerHash string `json:"winnerHash"`
}

// Manifest lists every path on the server.
type Manifest struct {
	Format  int               `json:"format"`
	Seq     uint64            `json:"seq"`
	Updated time.Time         `json:"updated"`
	Writer  string            `json:"writer"`
	KeyID   string            `json:"keyId"`
	Entries map[string]Entry  `json:"entries"`
	Devices map[string]Device `json:"devices"`
	// Removed lists the devices taken out of the vault: a device that finds
	// itself here stops syncing, unless it joined again since.
	Removed map[string]Removal `json:"removed,omitempty"`
	// Activity is what the devices did, newest last, the latest maxActivity.
	Activity []Activity `json:"activity,omitempty"`
	// PrevKeyID is the data key this one replaced.
	PrevKeyID string `json:"prevKeyId,omitempty"`
}

// Device is a device that syncs.
type Device struct {
	Name     string    `json:"name"`
	OS       string    `json:"os"`
	LastSync time.Time `json:"lastSync"`
	// Acknowledges applied deletions, not merely a read of the manifest.
	// Like LastSync, piggyback on normal writes and the hourly heartbeat.
	DeletesThrough uint64 `json:"deletesThrough,omitempty"`
	// Only progress beyond the conservative legacy watermark. Older writers
	// may drop these hints, delaying collection but never authorizing it.
	CategoryDeletes map[string]uint64 `json:"categoryDeletes,omitempty"`
	// Label is the name the user gave the device, which wins over Name.
	Label   string `json:"label,omitempty"`
	Version string `json:"version,omitempty"`
	Arch    string `json:"arch,omitempty"`
	// Machine identifies the computer, hashed: an app installed again on it
	// takes its old place instead of becoming another device.
	Machine string `json:"machine,omitempty"`
	// PubKey is the public key of the device's Identity.
	PubKey []byte `json:"pubKey,omitempty"`
	// Tailnet is where the device takes word of changes on its tailnet,
	// host:port, when it does.
	Tailnet string    `json:"tailnet,omitempty"`
	Joined  time.Time `json:"joined,omitzero"`
}

// DisplayName is the device's label, else its name.
func (d Device) DisplayName() string {
	if d.Label != "" {
		return d.Label
	}
	return d.Name
}

// sameInfo compares device metadata, excluding sync progress.
func (d Device) sameInfo(o Device) bool {
	return d.Name == o.Name && d.OS == o.OS && d.Label == o.Label && d.Version == o.Version && d.Arch == o.Arch &&
		d.Machine == o.Machine && string(d.PubKey) == string(o.PubKey) && d.Tailnet == o.Tailnet && d.Joined.Equal(o.Joined)
}

// Removal is a device taken out of the vault.
type Removal struct {
	At   time.Time `json:"at"`
	By   string    `json:"by"`
	Name string    `json:"name"`
}

// Activity is something a device did to the vault.
type Activity struct {
	At     time.Time `json:"at"`
	Device string    `json:"device"`
	// Kind is sync, join, rename, remove or rotate.
	Kind    string   `json:"kind"`
	Changes []Change `json:"changes,omitempty"`
	// Target is the device a rename or removal was about.
	Target string `json:"target,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Change is a path a sync sent.
type Change struct {
	Path    string `json:"path"`
	Label   string `json:"label,omitempty"`
	Deleted bool   `json:"deleted,omitempty"`
}

const maxActivity = 200

func (m *Manifest) addActivity(a Activity) {
	m.Activity = append(slices.Clone(m.Activity), a)
	if n := len(m.Activity) - maxActivity; n > 0 {
		m.Activity = m.Activity[n:]
	}
}

// errSealed is returned when the manifest does not open with the keys.
var errSealed = errors.New("the manifest does not open with this device's key")

// follow adopts the key in vault.json when it is not the device's: the copy
// sealed to the device, when another device replaced the key. It reports
// whether it adopted one.
func (e *Engine) follow(ctx context.Context, local map[string]Item, missing bool) (bool, error) {
	meta, err := ReadVault(ctx, e.Client, e.Dir)
	if err != nil {
		return false, err
	}
	if meta.Plain() != e.Keys.Plain() {
		return false, errors.New("vault encryption mode changed")
	}
	if meta.KeyID == e.Keys.ID {
		return false, nil
	}
	if missing {
		return false, errors.New("the vault key changed but the server manifest is missing")
	}
	keys, err := meta.OpenMember(e.State.DeviceID, e.Identity)
	if errors.Is(err, ErrNoMember) {
		if e.State.KeyShared || slices.Contains(meta.Removed, e.State.DeviceID) {
			// The device's key was published, and the device that replaced
			// the vault's key left it out on purpose.
			return false, &RemovedError{}
		}
		return false, ErrKeyReplaced
	}
	if err != nil {
		return false, err
	}
	return true, e.adoptVerified(ctx, keys, local)
}

// RemovedError is returned to a device that was removed from the vault.
type RemovedError struct {
	By string
	At time.Time
}

func (e *RemovedError) Error() string {
	if e.By == "" {
		return "this device was removed from sync"
	}
	return "this device was removed from sync by " + e.By
}

// ErrKeyReplaced is returned when another device replaced the vault's key
// and left none for this device: it needs the new passphrase.
var ErrKeyReplaced = errors.New("another device replaced the vault's key: enter the new passphrase")

// Item is a path's local data.
type Item struct {
	Data     []byte
	Modified time.Time
	// ConflictContent optionally identifies the part that prevents a merge.
	// This never replaces Data when comparing, uploading or resolving edits.
	ConflictContent []byte
	// An untouched installation default may adopt an existing remote
	// value on first contact. Never use this to discard a later edit.
	Bootstrap bool
}

// Source is the app's data.
type Source interface {
	// Snapshot returns every path to sync.
	Snapshot(ctx context.Context) (map[string]Item, error)
	// Apply writes pulled data: new data for paths, nil for deleted ones.
	Apply(ctx context.Context, changes map[string][]byte) error
	// Merge merges the versions of a path changed on both sides; it
	// returns false when the path does not merge.
	Merge(path string, base, local, remote []byte, preferRemote bool) ([]byte, bool)
	// KeepBoth keeps the remote version of a conflicting path as a copy,
	// beside the local one, and returns the path of the copy. Replaying
	// the same remote revision must reuse the copy, not overwrite edits.
	KeepBoth(ctx context.Context, path string, remote []byte, device string) (string, error)
}

// Conflict is a path both sides changed, which waits for the user.
type Conflict struct {
	Path           string    `json:"path"`
	LocalModified  time.Time `json:"localModified"`
	RemoteModified time.Time `json:"remoteModified"`
	RemoteDevice   string    `json:"remoteDevice"`
	// RemoteName is the name of the remote device.
	RemoteName    string    `json:"remoteName,omitempty"`
	LocalDeleted  bool      `json:"localDeleted"`
	RemoteDeleted bool      `json:"remoteDeleted"`
	Detected      time.Time `json:"detected"`
	// Remember failed merges for the same local input and remote object.
	LocalHash  string `json:"localHash,omitempty"`
	RemoteHash string `json:"remoteHash,omitempty"`
}

// Resolution of a conflict.
const (
	KeepLocal  = "local"
	KeepRemote = "remote"
	KeepBoth   = "both"
)

// IgnoredProfile is an inspection hint, never a sync baseline. A new kind
// becoming supported or a change in object hash requires a fresh inspection.
type IgnoredProfile struct {
	Hash string `json:"hash"`
	Kind string `json:"kind"`
}

// State is what a device remembers between syncs.
type State struct {
	// Local-only DAV account binding. An interrupted account replacement
	// must not reuse another vault's device identity or deletion baseline.
	AccountTarget string           `json:"accountTarget,omitempty"`
	DeviceID      string           `json:"deviceId"`
	KeyID         string           `json:"keyId"`
	LastSeq       uint64           `json:"lastSeq,omitempty"`
	LastDigest    string           `json:"lastDigest,omitempty"`
	Base          map[string]Entry `json:"base"`
	// BaseData keeps the base content of mergeable paths.
	BaseData        map[string][]byte         `json:"baseData"`
	IgnoredProfiles map[string]IgnoredProfile `json:"ignoredProfiles,omitempty"`
	LastSync        time.Time                 `json:"lastSync"`
	LastError       string                    `json:"lastError,omitempty"`
	// RetryAt is the server's cooldown for automatic requests, across restarts.
	RetryAt       time.Time              `json:"retryAt,omitzero"`
	Conflicts     []Conflict             `json:"conflicts"`
	Resolutions   map[string]string      `json:"resolutions"`
	PendingCopies map[string]pendingCopy `json:"pendingCopies,omitempty"`
	LastGC        time.Time              `json:"lastGc"`
	// Joined is when the device last joined the vault: removals before it
	// no longer apply.
	Joined time.Time `json:"joined,omitzero"`
	// History is what this device's syncs did, newest last.
	History []Event `json:"history,omitempty"`
	// KeyShared is set once the manifest lists the device's public key.
	KeyShared bool `json:"keyShared,omitempty"`
}

// Event is a sync of this device, for its history.
type Event struct {
	At        time.Time `json:"at"`
	Pushed    []string  `json:"pushed,omitempty"`
	Pulled    []string  `json:"pulled,omitempty"`
	Merged    []string  `json:"merged,omitempty"`
	Conflicts int       `json:"conflicts,omitempty"`
	Error     string    `json:"error,omitempty"`
	// Duration is in milliseconds.
	Duration int64 `json:"duration"`
}

const maxHistory = 100

// Record adds an event to the history.
func (s *State) Record(ev Event) {
	s.History = append(s.History, ev)
	if n := len(s.History) - maxHistory; n > 0 {
		s.History = slices.Clone(s.History[n:])
	}
}

// Report says what a sync did.
type Report struct {
	Pushed    []string   `json:"pushed"`
	Pulled    []string   `json:"pulled"`
	Merged    []string   `json:"merged"`
	Copies    []string   `json:"copies"`
	Conflicts []Conflict `json:"conflicts"`
	Retries   int        `json:"retries"`
	Devices   int        `json:"devices"`
	Duration  time.Duration
	// Partial is set only after the remaining plan and its bases committed.
	Partial bool `json:"partial,omitempty"`
	// A first-seen profile could not be inspected. Other independent
	// paths can still commit, but the caller must see a partial failure.
	deferred error
	// Labels names the paths sent and received, for people.
	Labels map[string]string `json:"labels,omitempty"`
}

// Changed reports whether the sync changed local data.
func (r Report) Changed() bool { return len(r.Pulled) > 0 || len(r.Merged) > 0 || len(r.Copies) > 0 }

// Engine syncs a source with a vault on a server.
type Engine struct {
	Client *webdav.Client
	Dir    string
	Keys   *Keys
	Source Source
	State  *State
	// Policy resolves conflicts: ask, newest, local or remote.
	Policy     string
	DeviceName string
	// Mergeable reports the paths whose versions merge.
	Mergeable func(path string) bool
	// Wanted reports the paths this device syncs, nil for all: the others
	// are left as they are here and on the server, not pulled, and not
	// pushed as deleted.
	Wanted func(path string) bool
	// InspectItem may hold unsupported profile kinds via Wanted. It reports
	// whether a first-sync difference is only bootstrap metadata.
	InspectItem func(path string, local, remote []byte) (equivalent bool, unsupportedKind string)
	// FilterItems rebuilds the per-manifest exclusions, including order,
	// before an idle check and again after every conditional retry.
	FilterItems func(Manifest, map[string]IgnoredProfile)
	// HoldUnavailable withholds a first-seen unreadable item and order via Wanted.
	HoldUnavailable func(path string)
	// Duplicates compares the exact documents that would coexist after
	// this plan. Return loser -> winner; never infer deletions from a
	// skipped local write on the next sync.
	Duplicates func(live map[string][]byte) (map[string]string, error)
	// Now is the clock, for tests.
	Now func() time.Time
	// Self is what the manifest says of this device, beside its name, OS
	// and the time of its sync, which the engine fills.
	Self Device
	// Identity is the device's key pair, to follow a replaced data key.
	Identity *Identity
	// Label names a path for people, from its content.
	Label func(path string, data []byte) string
	// OnKeys keeps the keys the engine adopted when another device
	// replaced the data key.
	OnKeys func(*Keys) error

	// MaxConcurrency bounds WebDAV transfers; non-positive uses the default.
	MaxConcurrency int

	// Cache may be carried over between runs on the same server and account.
	Cache ManifestCache
	cur   Manifest // the manifest of the sync in progress, for names
}

const manifestFile = "manifest.bin"

func (e *Engine) p(parts ...string) string { return path.Join(append([]string{e.Dir}, parts...)...) }

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

type remoteManifest struct {
	m      Manifest
	cached bool // a 304 must never initiate a maintenance write
	etag   string
	exists bool
	digest [sha256.Size]byte
}

func (e *Engine) remember(seq uint64, digest [sha256.Size]byte) {
	e.State.LastSeq, e.State.LastDigest = seq, hex.EncodeToString(digest[:])
}

// Sequence alone cannot distinguish two writers committing from the same
// parent. Persist the exact verified bytes, independently of the ETag cache.
func (e *Engine) checkRevision(rm remoteManifest) error {
	if rm.m.Seq < e.State.LastSeq {
		return errors.New("the server manifest is older than the last successful sync")
	}
	if rm.m.Seq == e.State.LastSeq && e.State.LastDigest != "" && hex.EncodeToString(rm.digest[:]) != e.State.LastDigest {
		return errors.New("different server manifests have the same sequence number")
	}
	return nil
}

// ManifestCache is a verified in-memory copy, never a substitute for checking
// the server. In particular, Base is not a valid cache: it omits excluded
// categories and intentionally retains older versions of conflicting objects.
type ManifestCache struct {
	dir, keyID string
	remote     remoteManifest
}

func (e *Engine) fetchManifest(ctx context.Context) (remoteManifest, error) {
	return e.readManifest(ctx, false)
}

func (e *Engine) readManifest(ctx context.Context, conditional bool) (remoteManifest, error) {
	var tag string
	if conditional && e.Cache.dir == e.Dir && e.Cache.keyID == e.Keys.ID {
		tag = e.Cache.remote.etag
	}
	data, etag, unchanged, err := e.Client.GetIfChanged(ctx, e.p(manifestFile), tag)
	if unchanged && err == nil && tag != "" {
		rm := e.Cache.remote
		rm.cached = true
		rm.m = rm.m.clone()
		return rm, nil
	}
	e.Cache = ManifestCache{}
	if errors.Is(err, webdav.ErrNotFound) {
		return remoteManifest{m: Manifest{Format: 1, Entries: map[string]Entry{}, Devices: map[string]Device{}, Removed: map[string]Removal{}}}, nil
	}
	if err != nil {
		return remoteManifest{}, err
	}
	var m Manifest
	if err := e.Keys.OpenJSON(data, "manifest", &m); err != nil {
		return remoteManifest{}, fmt.Errorf("%w: %v", errSealed, err)
	}
	if m.Format != 1 {
		return remoteManifest{}, errors.New("unsupported manifest format")
	}
	for _, en := range m.Entries {
		if !en.Deleted && !validObject(en) {
			return remoteManifest{}, errors.New("invalid object reference in manifest")
		}
	}
	if m.Entries == nil {
		m.Entries = map[string]Entry{}
	}
	if m.Devices == nil {
		m.Devices = map[string]Device{}
	}
	if m.Removed == nil {
		m.Removed = map[string]Removal{}
	}
	rm := remoteManifest{m: m, etag: etag, exists: true, digest: sha256.Sum256(data)}
	if etag != "" {
		e.Cache = ManifestCache{dir: e.Dir, keyID: e.Keys.ID, remote: rm}
		e.Cache.remote.m = m.clone()
	}
	return rm, nil
}

type action int

const (
	actNone action = iota
	actPush
	actPull
	actConverge
	actMerge
	actCopy // keep both: copy remote aside, then push local
	actConflict
	actDedup // delete in the same manifest as the winning document
)

type step struct {
	path     string
	act      action
	local    *Item
	remote   *Entry
	data     []byte // what to push (push, merge) or what was pulled
	copyData []byte // inspected remote bytes for KeepBoth, never pushed here
	dedup    *dedupReceipt
	reused   bool // a pre-existing object could be a GC candidate
}

// A 304 is an idle-sync optimization, not a safe basis for writes. Some
// WebDAV servers derive their ETag from just mtime and size, so consecutive
// revisions can share a tag. Fetch the current body in the same request if
// local changes, maintenance or a pending conflict could lead to a write.
func (e *Engine) idleManifest(hashes map[string]string) bool {
	m := e.Cache.remote.m
	if e.Cache.remote.etag == "" || len(e.State.Resolutions) > 0 || len(e.State.Conflicts) > 0 {
		return false
	}
	me, known := m.Devices[e.State.DeviceID]
	now := e.now()
	if !known || !me.sameInfo(e.self(me, true, now)) || now.Sub(me.LastSync) >= time.Hour || now.Sub(e.State.LastGC) >= 24*time.Hour {
		return false
	}
	if _, removed := m.Removed[e.State.DeviceID]; removed {
		return false
	}
	if e.FilterItems != nil && e.InspectItem != nil {
		e.FilterItems(m, e.State.IgnoredProfiles)
	}
	// All wanted live entries must match the local snapshot and base. A
	// deletion or a newly selected category must not look like an idle run.
	for p, hash := range hashes {
		if e.Wanted != nil && !e.Wanted(p) {
			continue
		}
		if b, ok := e.State.Base[p]; !ok || b.Deleted || b.Hash != hash {
			return false
		}
	}
	for p, b := range e.State.Base {
		if e.Wanted != nil && !e.Wanted(p) {
			continue
		}
		if _, ok := hashes[p]; ok == b.Deleted {
			return false
		}
		r, ok := m.Entries[p]
		if !ok || !r.Clock.Equal(b.Clock) || r.Deleted != b.Deleted || r.Hash != b.Hash {
			return false
		}
	}
	for p := range m.Entries {
		if _, ok := e.State.Base[p]; !ok && (e.Wanted == nil || e.Wanted(p)) {
			return false
		}
	}
	return true
}

func (e *Engine) snapshot(ctx context.Context) (map[string]Item, map[string]string, error) {
	local, err := e.Source.Snapshot(ctx)
	if err != nil {
		return nil, nil, err
	}
	hashes := make(map[string]string, len(local))
	for p, it := range local {
		hashes[p] = e.Keys.Hash(it.Data)
	}
	return local, hashes, nil
}

// Sync runs one sync.
func (e *Engine) Sync(ctx context.Context) (Report, error) {
	start := time.Now()
	var rep Report
	if e.State.DeviceID == "" {
		return rep, errors.New("the device has no ID")
	}
	if e.State.Base == nil || e.State.KeyID != e.Keys.ID {
		// A new vault: everything here is new to it.
		e.State.LastSeq, e.State.LastDigest = 0, ""
		e.State.IgnoredProfiles = nil
		e.State.Base, e.State.BaseData, e.State.KeyID = map[string]Entry{}, map[string][]byte{}, e.Keys.ID
	}
	if e.State.BaseData == nil {
		e.State.BaseData = map[string][]byte{}
	}
	local, hashes, err := e.snapshot(ctx)
	if err != nil {
		return rep, err
	}

	for attempt := 0; attempt < 4; attempt++ {
		rep = Report{Retries: attempt}
		rm, err := e.readManifest(ctx, attempt == 0 && e.idleManifest(hashes))
		if errors.Is(err, errSealed) || (err == nil && (!rm.exists || (rm.m.KeyID != "" && rm.m.KeyID != e.Keys.ID))) {
			// Never rebuild a missing manifest under a superseded key.
			followed, ferr := e.follow(ctx, local, err == nil && !rm.exists)
			if ferr != nil {
				return rep, ferr
			}
			if followed {
				for p, it := range local {
					hashes[p] = e.Keys.Hash(it.Data)
				}
				continue
			}
			if err == nil && rm.exists {
				return rep, errors.New("the manifest on the server belongs to another vault")
			}
		}
		if err != nil {
			return rep, err
		}
		if rm.exists {
			if err := e.checkRevision(rm); err != nil {
				return rep, err
			}
		}
		if r, ok := rm.m.Removed[e.State.DeviceID]; ok && !r.At.Before(e.State.Joined) {
			return rep, e.removedError(rm.m, r)
		}
		if !rm.exists {
			// Rebuild, not a mass deletion. Preserve sequence and known tombstones.
			rm.m.Seq = e.State.LastSeq
			for p, b := range e.State.Base {
				if b.Deleted {
					rm.m.Entries[p] = b
				}
			}
			if err := e.Client.MkdirAll(ctx, e.p("objects")); err != nil {
				return rep, err
			}
		}
		e.cur = rm.m
		// Retry mirror cleanup after an interrupted device removal, including
		// a rotation committed before the local state could be saved.
		if err := e.applyRemovedUsage(ctx, rm.m, local, hashes); err != nil {
			return rep, err
		}
		// A failed conditional write must not turn a tentative merge into
		// the next attempt's local hash.
		planned := maps.Clone(hashes)
		steps, err := e.plan(ctx, local, planned, rm.m, &rep)
		if err != nil {
			return rep, err
		}
		created, err := e.prepareCopies(ctx, steps, local)
		if err != nil {
			return rep, err
		}
		if created {
			local, hashes, err = e.snapshot(ctx)
			if err != nil {
				return rep, err
			}
			planned = maps.Clone(hashes)
			steps, err = e.plan(ctx, local, planned, rm.m, &rep)
			if err != nil {
				return rep, err
			}
		}
		if err := e.checkCopies(steps, planned, &rep); err != nil {
			return rep, err
		}
		if !rm.cached {
			if err := e.planDuplicates(steps, planned, &rep); err != nil {
				return rep, err
			}
		}
		next, err := e.buildManifest(ctx, rm.m, steps, planned)
		if err != nil {
			return rep, err
		}
		for _, p := range rep.Copies {
			if cp, ok := next.Entries[p]; !ok || cp.Deleted || cp.Hash != hashes[p] {
				return rep, errors.New("cannot publish both versions of the conflict")
			}
		}
		changedRemote := false
		for _, s := range steps {
			if s.act == actPush || s.act == actMerge || s.act == actCopy || s.act == actDedup {
				changedRemote = true
			}
		}
		me, known := rm.m.Devices[e.State.DeviceID]
		_, removed := rm.m.Removed[e.State.DeviceID]
		stale := !known || removed || !me.sameInfo(next.Devices[e.State.DeviceID]) || e.now().Sub(me.LastSync) > time.Hour
		if changedRemote || !rm.exists || stale {
			e.acknowledgeDeletes(&next, hashes, rm.exists && known && !removed)
			ok, err := e.writeManifest(ctx, rm, next, steps...)
			if err != nil {
				return rep, err
			}
			if !ok {
				continue // another device synced in between: start over
			}
		} else {
			next = rm.m
			e.remember(rm.m.Seq, rm.digest)
		}
		// The manifest is written: apply what came from the server.
		if err := e.applyLocal(ctx, steps, &rep); err != nil {
			// Verified outgoing changes no longer have a pending local
			// write. If another path failed, keep its own baseline intact
			// but do not turn our next edit into a conflict with ourselves.
			for _, s := range steps {
				if s.act != actPush && s.act != actCopy && s.act != actConverge {
					continue
				}
				entry, ok := next.Entries[s.path]
				if !ok {
					continue
				}
				e.State.Base[s.path] = entry
				if entry.Deleted {
					delete(e.State.BaseData, s.path)
				} else if e.mergeable(s.path) && s.local != nil {
					e.State.BaseData[s.path] = s.local.Data
				}
				delete(e.State.Resolutions, s.path)
				delete(e.State.PendingCopies, s.path)
			}
			return rep, err
		}
		oldBase := e.State.Base
		e.State.Base = maps.Clone(next.Entries)
		// Freeze previously synced bases while disabled. Never add an
		// unseen path: enabling it later must pull, not publish a deletion.
		if e.Wanted != nil {
			for p := range e.State.Base {
				if !e.Wanted(p) {
					delete(e.State.Base, p)
				}
			}
			for p, b := range oldBase {
				if !e.Wanted(p) {
					if _, present := next.Entries[p]; present || (known && rm.exists) {
						e.State.Base[p] = b
					}
				}
			}
		}
		// A conflict keeps its base until it is resolved, or the next sync
		// would take the local side for the only one that changed.
		for _, c := range rep.Conflicts {
			if en, ok := oldBase[c.Path]; ok {
				e.State.Base[c.Path] = en
			} else {
				delete(e.State.Base, c.Path)
			}
		}
		for _, s := range steps {
			if !e.mergeable(s.path) {
				continue
			}
			switch {
			case s.act == actConflict:
				// A conflict keeps its base until it is resolved.
			case s.act == actDedup || s.act == actPull && s.data == nil:
				delete(e.State.BaseData, s.path) // the server deleted it
			case s.data != nil:
				e.State.BaseData[s.path] = s.data // merged, pulled or pushed data
			case s.local != nil:
				e.State.BaseData[s.path] = s.local.Data // converged, or local won
			default:
				delete(e.State.BaseData, s.path)
			}
		}
		for p := range e.State.BaseData {
			if en, ok := e.State.Base[p]; !ok || en.Deleted {
				delete(e.State.BaseData, p)
			}
		}
		for p := range e.State.IgnoredProfiles {
			if e.Wanted == nil || e.Wanted(p) {
				delete(e.State.IgnoredProfiles, p)
			}
		}
		e.cur = next
		for _, c := range e.State.Conflicts {
			if e.Wanted != nil && !e.Wanted(c.Path) && e.State.Resolutions[c.Path] != "" {
				rep.Conflicts = append(rep.Conflicts, c)
			}
		}
		e.State.Conflicts = rep.Conflicts
		// Consume decisions only once the verified manifest and local apply
		// both succeeded, including convergence after a lost PUT reply.
		for p := range e.State.Resolutions {
			if e.Wanted == nil || e.Wanted(p) {
				delete(e.State.Resolutions, p)
				delete(e.State.PendingCopies, p)
			}
		}
		e.State.LastSync, e.State.LastError = e.now(), ""
		e.State.KeyShared = len(next.Devices[e.State.DeviceID].PubKey) > 0
		rep.Devices = len(next.Devices)
		rep.Duration = time.Since(start)
		rep.Labels = map[string]string{}
		for _, list := range [][]string{rep.Pushed, rep.Pulled, rep.Merged} {
			for _, p := range list {
				if l := next.Entries[p].Label; l != "" {
					rep.Labels[p] = l
				}
			}
		}
		if rep.deferred != nil {
			rep.Partial = true
			return rep, rep.deferred
		}
		if rm.exists {
			e.maybeGC(ctx, next)
		} else {
			// A rebuild may omit objects known only to another device.
			e.State.LastGC = e.now()
		}
		return rep, nil
	}
	return rep, errors.New("other devices kept changing the server; try again")
}

func (e *Engine) mergeable(p string) bool { return e.Mergeable != nil && e.Mergeable(p) }

// plan decides what to do with each path.
func (e *Engine) plan(ctx context.Context, local map[string]Item, hashes map[string]string, remote Manifest, rep *Report) ([]step, error) {
	if e.FilterItems != nil && e.InspectItem != nil {
		maps.DeleteFunc(e.State.IgnoredProfiles, func(p string, hint IgnoredProfile) bool {
			r, exists := remote.Entries[p]
			return !exists || r.Deleted
		})
		e.FilterItems(remote, e.State.IgnoredProfiles)
	}
	paths := map[string]bool{}
	for p := range local {
		paths[p] = true
	}
	for p := range e.State.Base {
		paths[p] = true
	}
	for p := range remote.Entries {
		paths[p] = true
	}
	sorted := slices.Sorted(maps.Keys(paths))
	// Pull and merge results stay resident until the entire plan is applied.
	remaining := 256 << 20
	rep.deferred = nil
	var steps []step
	var conflicts []Conflict
	previous := make(map[string]Conflict, len(e.State.Conflicts))
	for _, c := range e.State.Conflicts {
		previous[c.Path] = c
	}
	for _, p := range sorted {
		if e.Wanted != nil && !e.Wanted(p) {
			continue
		}
		it, lExists := local[p]
		var lp *Item
		if lExists {
			lp = &it
		}
		b, hasBase := e.State.Base[p]
		r, hasRemote := remote.Entries[p]
		// A legacy base may predate type filtering. Once the type becomes
		// supported, never treat its absence here as an intentional delete.
		if _, ignored := e.State.IgnoredProfiles[p]; ignored && !lExists && hasRemote && !r.Deleted {
			b, hasBase = Entry{}, false
		}
		// Older clients pruned tombstones. Membership alone does not prove
		// deletion: a lost concurrent commit also drops newly created paths.
		if _, known := remote.Devices[e.State.DeviceID]; known && !hasRemote && hasBase && !b.Deleted {
			if !remote.recordedDeletion(p) {
				return nil, fmt.Errorf("server manifest lost %s without a deletion record", p)
			}
			r, hasRemote = Entry{Deleted: true}, true
		}
		var rp *Entry
		if hasRemote {
			rp = &r
		}
		bLive := hasBase && !b.Deleted
		rLive := hasRemote && !r.Deleted
		if bLive && rLive && b.Hash != "changed" && b.Hash != r.Hash && b.Clock.Equal(r.Clock) {
			return nil, fmt.Errorf("server changed %s without advancing its version", p)
		}
		localChanged := lExists != bLive || (lExists && bLive && hashes[p] != b.Hash)
		remoteChanged := hasRemote && (!hasBase || r.Deleted != b.Deleted || !r.Clock.Equal(b.Clock))
		s := step{path: p, local: lp, remote: rp}
		// A future profile kind can share a known path. Inspect before even a
		// local-wins decision or a deletion based on a legacy baseline. Reuse
		// verified base bytes and avoid refetching an unchanged conflict.
		var inspected []byte
		equivalent := false
		c, pending := previous[p]
		_, hasMergeBase := e.State.BaseData[p]
		cachedConflict := pending && lExists && localChanged && remoteChanged && hasMergeBase && e.mergeable(p) &&
			e.State.Resolutions[p] == "" && c.RemoteHash == r.Hash && c.LocalHash == e.conflictHash(lp, false)
		if e.InspectItem != nil && strings.HasPrefix(p, "profiles/item/") && rLive && hashes[p] != r.Hash && !cachedConflict {
			inspected = e.State.BaseData[p]
			if inspected == nil || e.Keys.Hash(inspected) != r.Hash {
				var err error
				if !validObject(r) || r.Size > remaining {
					err = errors.New("invalid or oversized sync object")
				} else {
					remaining -= r.Size
					inspected, err = e.download(ctx, r)
				}
				if err == nil && !json.Valid(inspected) {
					err = errors.New("unrecognized profile envelope")
				}
				if err != nil {
					// Never mask a change to an owned path, a user decision,
					// cancellation, or a server-wide cooldown. No negative
					// caching: retry the same hash after remote repair.
					if e.HoldUnavailable == nil || e.Wanted == nil || hasBase || lExists || pending || ctx.Err() != nil || e.Client.RetryAt().After(e.now()) {
						return nil, err
					}
					e.HoldUnavailable(p)
					if e.Wanted(p) {
						return nil, err
					}
					if rep.deferred == nil {
						rep.deferred = fmt.Errorf("sync incomplete: cannot inspect %s: %w", p, err)
					}
					continue
				}
			}
			var unsupported string
			equivalent, unsupported = e.InspectItem(p, it.Data, inspected)
			if unsupported != "" && len(unsupported) <= 128 {
				if e.State.IgnoredProfiles == nil {
					e.State.IgnoredProfiles = make(map[string]IgnoredProfile)
				}
				e.State.IgnoredProfiles[p] = IgnoredProfile{Hash: r.Hash, Kind: unsupported}
			}
			if e.Wanted != nil && !e.Wanted(p) {
				continue
			}
		}

		switch {
		case !hasBase && (equivalent || it.Bootstrap && rLive && hashes[p] != r.Hash):
			s.act = actPull // adopt the exact remote representation
		case !localChanged && !remoteChanged:
			if lExists && !hasRemote {
				s.act = actPush // the server lost it (a reset vault): restore it
			}
		case localChanged && !remoteChanged:
			if lExists || hasRemote {
				s.act = actPush
			}
		case !localChanged && remoteChanged:
			if rLive || lExists {
				s.act = actPull
			} else {
				s.act = actConverge
			}
		default: // both changed
			switch {
			case (lExists && rLive && hashes[p] == r.Hash) || (!lExists && !rLive):
				s.act = actConverge
			default:
				c, known := previous[p]
				if known && e.State.Resolutions[p] != "" && !e.sameConflict(c, lp, r) {
					// Never apply a decision to a different pair after a retry.
					s.act = e.conflict(p, lp, r, &conflicts)
				} else {
					s.act = e.resolve(p, lp, r, &conflicts)
				}
			}
		}
		conflictHash := hashes[p]
		if s.act == actMerge && lp.ConflictContent != nil {
			conflictHash = e.Keys.Hash(lp.ConflictContent)
		}
		if c, ok := previous[p]; s.act == actMerge && ok && c.LocalHash == conflictHash && c.RemoteHash == r.Hash {
			// resolve has already checked for an explicit user choice.
			s.act = actConflict
			conflicts = append(conflicts, c)
		}
		if s.act == actPull || s.act == actMerge {
			s.data = inspected
		} else if s.act == actCopy {
			s.copyData = inspected
		}
		if inspected == nil && rLive && (s.act == actPull || s.act == actMerge || s.act == actCopy) {
			if r.Size > remaining {
				return nil, errors.New("too much data to download in one sync")
			}
			remaining -= r.Size
		}
		// A path that merges is kept even when it is converged, so that its
		// base data is recorded for the next merge: a path that was in sync
		// before it became mergeable has none otherwise.
		if s.act != actNone || e.mergeable(p) {
			steps = append(steps, s)
		}
	}
	// Parallelize the transfers, not source callbacks or state changes.
	// Inspected profile bytes are already verified and must not be fetched twice.
	if err := e.prefetch(ctx, steps, actMerge); err != nil {
		return nil, err
	}
	for i := range steps {
		s := &steps[i]
		if s.act != actMerge {
			continue
		}
		p, lp, r := s.path, s.local, *s.remote
		preferRemote := r.Modified.After(lp.Modified)
		if e.Policy == KeepRemote {
			preferRemote = true
		} else if e.Policy == KeepLocal {
			preferRemote = false
		}
		merged, ok := e.Source.Merge(p, e.State.BaseData[p], lp.Data, s.data, preferRemote)
		if !ok {
			s.act = e.conflict(p, lp, r, &conflicts)
			s.data = nil
		} else {
			s.data = merged
			hashes[p] = e.Keys.Hash(merged)
		}
	}
	// Merge failures were discovered in a second pass. Keep notification
	// order stable across retries, including cached conflicts.
	slices.SortFunc(conflicts, func(a, b Conflict) int { return strings.Compare(a.Path, b.Path) })
	rep.Conflicts = conflicts
	return steps, nil
}

// Compare only resolved documents. A stale local observation, a conflicting
// item or a tombstone cannot elect a winner. Recompute after every replan.
func (e *Engine) planDuplicates(steps []step, hashes map[string]string, rep *Report) error {
	if e.Duplicates == nil || e.InspectItem == nil {
		return nil
	}
	// A fresh manifest can also contain duplicates that predate this
	// client. Explicitly resolved documents are live; KeepBoth is not a
	// request to remove either of its two versions.
	live := make(map[string][]byte)
	for _, s := range steps {
		if !strings.HasPrefix(s.path, "profiles/item/") || s.act == actConflict || s.act == actCopy {
			continue
		}
		data := s.data
		if data == nil && s.act != actPull && s.local != nil {
			data = s.local.Data
		}
		if data != nil {
			live[s.path] = data
		}
	}
	losers, err := e.Duplicates(live)
	if err != nil {
		return err
	}
	for i := range steps {
		s := &steps[i]
		winner, drop := losers[s.path]
		if !drop {
			// The prior manifest may have committed just before a crash.
			// A device ID alone is never permission to delete a local edit.
			if s.act != actConflict || s.local == nil || s.remote == nil || !s.remote.Deleted || s.remote.Device != e.State.DeviceID || s.remote.Dedup == nil || !strings.HasPrefix(s.path, "profiles/item/") {
				continue
			}
			d := s.remote.Dedup
			body := live[d.Winner]
			if body == nil || losers[d.Winner] != "" || d.LocalHash != hashes[s.path] || d.WinnerHash != e.Keys.Hash(body) {
				continue
			}
			pair, err := e.Duplicates(map[string][]byte{s.path: s.local.Data, d.Winner: body})
			if err != nil || pair[s.path] != d.Winner {
				continue
			}
			s.act = actPull // consume the existing tombstone, never republish it
			rep.Conflicts = slices.DeleteFunc(rep.Conflicts, func(c Conflict) bool { return c.Path == s.path })
			continue
		}
		if live[s.path] == nil || live[winner] == nil || losers[winner] != "" {
			return errors.New("invalid subscription deduplication plan")
		}
		if s.remote == nil || s.remote.Deleted {
			// A private loser has no live server document to retire.
			s.act, s.data = actPull, nil
		} else {
			s.act, s.data = actDedup, nil
			if s.local != nil {
				s.dedup = &dedupReceipt{LocalHash: e.Keys.Hash(s.local.Data), Winner: winner, WinnerHash: e.Keys.Hash(live[winner])}
			}
		}
		delete(hashes, s.path)
	}
	return nil
}

// resolve decides a path changed differently on both sides.
func (e *Engine) resolve(p string, lp *Item, r Entry, conflicts *[]Conflict) action {
	if choice, ok := e.State.Resolutions[p]; ok {
		switch choice {
		case KeepLocal:
			return actPush
		case KeepRemote:
			return actPull
		case KeepBoth:
			if lp != nil && !r.Deleted {
				return actCopy
			}
			if lp != nil {
				return actPush
			}
			return actPull
		}
	}
	if lp != nil && !r.Deleted && e.mergeable(p) {
		if _, ok := e.State.BaseData[p]; ok {
			return actMerge
		}
	}
	// A changed subscription body may be a refresh or a manual edit. Never
	// silently discard it or undo a deletion just because the body changed.
	// Metadata-only refreshes already compare equal in the source snapshot.
	if lp != nil && r.Deleted {
		if b, known := e.State.Base[p]; !known || b.Hash == "changed" {
			// No evidence that this copy was edited after the deletion.
			return e.conflict(p, lp, r, conflicts)
		}
	}
	switch e.Policy {
	case KeepLocal:
		return actPush
	case KeepRemote:
		return actPull
	case "newest":
		// A local deletion has no timestamp; a pruned tombstone may
		// have none either. Don't guess which change came last.
		if lp == nil || lp.Modified.IsZero() || r.Modified.IsZero() {
			return e.conflict(p, lp, r, conflicts)
		}
		if r.Modified.After(lp.Modified) {
			return actPull
		}
		return actPush
	}
	return e.conflict(p, lp, r, conflicts)
}

func (e *Engine) conflictHash(it *Item, remoteDeleted bool) string {
	if it == nil {
		return ""
	}
	if it.ConflictContent != nil && !remoteDeleted {
		return e.Keys.Hash(it.ConflictContent)
	}
	return e.Keys.Hash(it.Data)
}

func (e *Engine) sameConflict(c Conflict, lp *Item, r Entry) bool {
	return c.RemoteDeleted == r.Deleted && c.LocalDeleted == (lp == nil) &&
		(c.RemoteHash == "" || c.RemoteHash == r.Hash) && (c.LocalHash == "" || c.LocalHash == e.conflictHash(lp, r.Deleted))
}

// conflict records a path waiting for the user to choose a side.
func (e *Engine) conflict(p string, lp *Item, r Entry, conflicts *[]Conflict) action {
	var modified time.Time
	if lp != nil {
		modified = lp.Modified
	}
	*conflicts = append(*conflicts, Conflict{
		Path: p, LocalModified: modified, RemoteModified: r.Modified, RemoteDevice: r.Device, RemoteName: e.deviceName(r.Device),
		LocalDeleted: lp == nil, RemoteDeleted: r.Deleted, Detected: e.now(),
		LocalHash: e.conflictHash(lp, r.Deleted), RemoteHash: r.Hash,
	})
	return actConflict
}

var objectHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validObject(en Entry) bool {
	return !en.Deleted && objectHash.MatchString(en.Hash) && en.Size >= 0 && en.Size <= maxPlain
}

func (e *Engine) download(ctx context.Context, en Entry) ([]byte, error) {
	if !validObject(en) {
		return nil, errors.New("invalid object reference")
	}
	// Leave room for gzip expansion and the object envelope.
	data, _, err := e.Client.GetLimited(ctx, e.p("objects", en.Hash+".bin"), int64(en.Size)+(1<<20))
	if err != nil {
		return nil, fmt.Errorf("download %.8s: %w", en.Hash, err)
	}
	plain, err := e.Keys.openLimited(data, en.Hash, en.Size)
	if err != nil {
		return nil, err
	}
	if len(plain) != en.Size {
		return nil, errors.New("the object size does not match the manifest")
	}
	if e.Keys.Hash(plain) != en.Hash {
		return nil, fmt.Errorf("the object %.8s does not match its name", en.Hash)
	}
	return plain, nil
}

// upload stores an object, unless the server has it.
func (e *Engine) upload(ctx context.Context, hash string, plain []byte) error {
	return e.putObject(ctx, hash, plain, nil, new(dirRecovery))
}

func (e *Engine) putObject(ctx context.Context, hash string, plain []byte, reused *bool, recovery *dirRecovery) error {
	sealed, err := e.Keys.Seal(plain, hash)
	if err != nil {
		return err
	}
	name := e.p("objects", hash+".bin")
	_, err = e.Client.Put(ctx, name, sealed, webdav.Condition{IfNoneMatch: true})
	if errors.Is(err, webdav.ErrNotFound) {
		// Recover a deleted objects directory only once per upload batch.
		if err := recovery.ensure(ctx, func(ctx context.Context) error {
			return e.Client.MkdirAll(ctx, e.p("objects"))
		}); err != nil {
			return err
		}
		_, err = e.Client.Put(ctx, name, sealed, webdav.Condition{IfNoneMatch: true})
	}
	if errors.Is(err, webdav.ErrPrecondition) {
		if reused != nil {
			*reused = true
		}
		return nil
	}
	return err
}

// buildManifest uploads the objects of pushed paths and returns the new
// manifest.
func (e *Engine) buildManifest(ctx context.Context, remote Manifest, steps []step, hashes map[string]string) (Manifest, error) {
	next := remote.clone()
	now := e.now().UTC()
	var changes []Change
	type uploadJob struct {
		hash   string
		data   []byte
		reused *bool
	}
	var jobs []uploadJob
	seen := map[string]bool{}
	for i := range steps {
		s := &steps[i]
		switch s.act {
		case actPush, actMerge, actCopy, actDedup:
			clock := e.State.Base[s.path].Clock
			if s.remote != nil {
				clock = clock.Merge(s.remote.Clock)
			}
			en := Entry{Device: e.State.DeviceID, Clock: clock.Inc(e.State.DeviceID), Modified: now}
			data := s.data
			if data == nil && s.local != nil {
				data = s.local.Data
			}
			if s.act == actDedup || s.local == nil && s.act == actPush {
				en.Deleted = true
				en.Dedup = s.dedup
				if s.remote != nil {
					en.Label = s.remote.Label
				} else {
					en.Label = e.State.Base[s.path].Label
				}
			} else {
				en.Label = e.label(s.path, data)
				en.Hash, en.Size = hashes[s.path], len(data)
				if s.local != nil && !s.local.Modified.IsZero() && s.act == actPush {
					en.Modified = s.local.Modified.UTC()
				}
				if !seen[en.Hash] {
					seen[en.Hash] = true
					// One representative per hash is enough for the locked
					// reuse check before publication, even across duplicate paths.
					jobs = append(jobs, uploadJob{en.Hash, data, &s.reused})
				}
			}
			next.Entries[s.path] = en
			changes = append(changes, Change{Path: s.path, Label: en.Label, Deleted: en.Deleted})
		}
	}
	var recovery dirRecovery
	if err := runParallel(ctx, e.concurrency(), len(jobs), func(batch context.Context, i int) error {
		// Stop dispatch on the first error, but do not abort a sibling PUT
		// mid-body: some DAV servers then retain a truncated object under
		// the final hash. The original caller can still cancel the request.
		if err := batch.Err(); err != nil {
			return err
		}
		j := jobs[i]
		return e.putObject(ctx, j.hash, j.data, j.reused, &recovery)
	}); err != nil {
		return Manifest{}, err
	}
	if len(changes) > 0 {
		next.addActivity(Activity{At: now, Device: e.State.DeviceID, Kind: "sync", Changes: changes})
	}
	next.Format, next.KeyID = 1, e.Keys.ID
	next.Seq++
	next.Updated, next.Writer = now, e.State.DeviceID
	old, known := next.Devices[e.State.DeviceID]
	if r, ok := next.Removed[e.State.DeviceID]; ok && r.At.Before(e.State.Joined) {
		// Removed once, joined again since.
		delete(next.Removed, e.State.DeviceID)
		known = false
	}
	next.Devices[e.State.DeviceID] = e.self(old, known, now)
	if !known {
		next.addActivity(Activity{At: now, Device: e.State.DeviceID, Kind: "join"})
	}
	next.pruneRemoved(now)
	return next, nil
}

// Keep the set bounded and stable across clients, independent of their
// enabled categories. Unknown namespaces share a conservative fallback.
func deleteCategory(p string) string {
	switch {
	case strings.HasPrefix(p, "usage/"):
		return "stats"
	case strings.HasPrefix(p, "profiles/"):
		return "profiles"
	case p == "tailscale" || p == "tailscale/authkey":
		return "tailscale"
	case p == "settings", p == "dns":
		return p
	default:
		return "other"
	}
}

// The manifest is committed BEFORE applyLocal. Only a matching base from
// a previous successful sync plus absence in this snapshot can confirm a
// deletion. Stop at the first gap, including a disabled or held category.
func (e *Engine) acknowledgeDeletes(next *Manifest, hashes map[string]string, known bool) {
	if next.Seq == 0 {
		return
	}
	limit := min(e.State.LastSeq, next.Seq-1)
	if !known {
		limit = 0
	}
	through := limit
	progress := make(map[string]uint64)
	for p, en := range next.Entries {
		if !en.Deleted {
			continue
		}
		cat := deleteCategory(p)
		if _, ok := progress[cat]; !ok {
			progress[cat] = limit
		}
		wanted := e.Wanted == nil || e.Wanted(p)
		if en.DeletedSeq == 0 || en.DeletedSeq >= next.Seq {
			if !wanted {
				// No identity and outside our scope: leave it untouched.
				through, progress[cat] = 0, 0
				continue
			}
			en.DeletedSeq = next.Seq
			next.Entries[p] = en
		}
		if en.DeletedSeq > progress[cat] {
			continue
		}
		b := e.State.Base[p]
		_, present := hashes[p]
		if present || !b.Deleted || b.DeletedSeq != en.DeletedSeq || !b.Clock.Equal(en.Clock) ||
			b.Device != en.Device || !b.Modified.Equal(en.Modified) || !wanted {
			progress[cat] = en.DeletedSeq - 1
			through = min(through, progress[cat])
		}
	}
	me := next.Devices[e.State.DeviceID]
	me.DeletesThrough, me.CategoryDeletes = through, nil
	for cat, seq := range progress {
		if seq > through {
			if me.CategoryDeletes == nil {
				me.CategoryDeletes = make(map[string]uint64)
			}
			me.CategoryDeletes[cat] = seq
		}
	}
	next.Devices[e.State.DeviceID] = me
	// Count every enrolled device, even long-offline and legacy clients.
	// Missing category progress falls back only to a valid global ack.
	for _, d := range next.Devices {
		for cat, seq := range progress {
			ack, ok := d.CategoryDeletes[cat]
			if !ok {
				ack = d.DeletesThrough
			}
			if ack >= next.Seq || d.DeletesThrough >= next.Seq {
				ack = 0
			}
			progress[cat] = min(seq, ack)
		}
	}
	for p, en := range next.Entries {
		if en.Deleted && en.DeletedSeq != 0 && en.DeletedSeq <= progress[deleteCategory(p)] && !en.Modified.IsZero() && next.Updated.Sub(en.Modified) >= 180*24*time.Hour {
			delete(next.Entries, p)
		}
	}
}

// self is this device's entry in the manifest, keeping what the old one
// had of the user's.
func (e *Engine) self(old Device, known bool, now time.Time) Device {
	d := e.Self
	d.Name, d.OS, d.LastSync = e.DeviceName, runtime.GOOS, now
	if known {
		d.Label, d.Joined = old.Label, old.Joined
	}
	if d.Joined.IsZero() {
		d.Joined = now
		if !e.State.Joined.IsZero() {
			d.Joined = e.State.Joined.UTC()
		}
	}
	return d
}

func (e *Engine) removedError(m Manifest, r Removal) error {
	by := r.By
	if d, ok := m.Devices[r.By]; ok {
		by = d.DisplayName()
	}
	return &RemovedError{By: by, At: r.At}
}

// clone copies the manifest's maps and lists, so that changes to the copy
// leave the original as it is.
func (m Manifest) clone() Manifest {
	out := m
	out.Entries = maps.Clone(m.Entries)
	out.Devices = maps.Clone(m.Devices)
	for id, d := range out.Devices {
		if d.CategoryDeletes != nil {
			d.CategoryDeletes = maps.Clone(d.CategoryDeletes)
			out.Devices[id] = d
		}
	}
	out.Removed = maps.Clone(m.Removed)
	out.Activity = slices.Clone(m.Activity)
	if out.Entries == nil {
		out.Entries = map[string]Entry{}
	}
	if out.Devices == nil {
		out.Devices = map[string]Device{}
	}
	if out.Removed == nil {
		out.Removed = map[string]Removal{}
	}
	return out
}

// pruneRemoved forgets removals older than half a year.
func (m *Manifest) pruneRemoved(now time.Time) {
	for id, r := range m.Removed {
		if now.Sub(r.At) > 180*24*time.Hour {
			delete(m.Removed, id)
		}
	}
}

func (e *Engine) label(path string, data []byte) string {
	if e.Label == nil {
		return ""
	}
	return e.Label(path, data)
}

// A vault envelope alone is not proof of a successful rotation. Never save
// a replacement key until it opens a non-rollback manifest for that key.
func (e *Engine) adoptVerified(ctx context.Context, keys *Keys, local map[string]Item) error {
	probe := Engine{Client: e.Client, Dir: e.Dir, Keys: keys}
	rm, err := probe.fetchManifest(ctx)
	if err != nil {
		return err
	}
	if !rm.exists || rm.m.KeyID != keys.ID || keys.Plain() || (rm.m.Seq == e.State.LastSeq && e.State.LastDigest == "") {
		return errors.New("cannot verify the replacement vault key")
	}
	if err := e.checkRevision(rm); err != nil {
		return err
	}
	if err := e.adopt(keys, local); err != nil {
		return err
	}
	e.remember(rm.m.Seq, rm.digest)
	return nil
}

// adopt switches to keys another device put in place of the current ones,
// and carries the base over: a path's base hash names its content under the
// old naming key; the device that replaced the key kept every content as it
// was, so a path unchanged here gets its hash under the new key, and one
// changed here stays changed.
func (e *Engine) adopt(keys *Keys, local map[string]Item) error {
	old := e.Keys
	base := maps.Clone(e.State.Base)
	for p, b := range base {
		if b.Deleted {
			continue
		}
		if data := e.State.BaseData[p]; data != nil && old.Hash(data) == b.Hash {
			b.Hash = keys.Hash(data)
		} else if it, ok := local[p]; ok && old.Hash(it.Data) == b.Hash {
			b.Hash = keys.Hash(it.Data)
		} else {
			b.Hash = "changed"
		}
		base[p] = b
	}
	if e.OnKeys != nil {
		if err := e.OnKeys(keys); err != nil {
			return err
		}
	}
	e.Keys, e.State.Base, e.State.KeyID = keys, base, keys.ID
	return nil
}

// writeManifest writes next if the server still has what was read. It
// returns false when it lost a race.
func (e *Engine) writeManifest(ctx context.Context, rm remoteManifest, next Manifest, steps ...step) (bool, error) {
	sealed, err := e.Keys.SealJSON(next, "manifest")
	if err != nil {
		return false, err
	}
	cond := webdav.Condition{IfMatch: webdav.StrongETag(rm.etag), IfNoneMatch: !rm.exists}
	// Reusing a previously orphaned object also needs exclusion with GC,
	// even when the manifest itself supports compare-and-swap.
	if cond.IfMatch == "" || slices.ContainsFunc(steps, func(s step) bool { return s.reused }) {
		l, err := e.lock(ctx)
		if err != nil {
			return false, err
		}
		defer l.release()
		ctx = l.ctx
		if !rm.exists || !e.Keys.Plain() {
			meta, _, err := e.lockedVault(l)
			if err != nil {
				return false, err
			}
			if meta.KeyID != e.Keys.ID || meta.Plain() != e.Keys.Plain() {
				return false, webdav.ErrPrecondition
			}
		}
		for _, s := range steps {
			if !s.reused {
				continue
			}
			if _, err := e.download(ctx, next.Entries[s.path]); errors.Is(err, webdav.ErrNotFound) {
				return false, nil // GC won before the lock: upload again
			} else if err != nil {
				return false, err
			}
		}
		cur, err := e.fetchManifest(ctx)
		if err != nil {
			return false, err
		}
		if cur.exists != rm.exists || cur.digest != rm.digest {
			return false, nil
		}
		if err := l.check(); err != nil {
			return false, err
		}
	} else if !e.Keys.Plain() {
		meta, err := ReadVault(ctx, e.Client, e.Dir)
		if err != nil {
			return false, err
		}
		if meta.KeyID != e.Keys.ID || meta.Plain() {
			return false, webdav.ErrPrecondition
		}
	}
	if _, err := e.Client.Put(ctx, e.p(manifestFile), sealed, cond); errors.Is(err, webdav.ErrPrecondition) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	// Some servers ignore conditions; read the manifest back to be sure
	// that this write is the one that stayed.
	check, err := e.fetchManifest(ctx)
	if err != nil {
		return false, err
	}
	if !check.exists || check.digest != sha256.Sum256(sealed) {
		return false, nil
	}
	e.remember(check.m.Seq, check.digest)
	return true, nil
}

// applyLocal writes what was pulled or merged.
func (e *Engine) applyLocal(ctx context.Context, steps []step, rep *Report) error {
	if err := e.prefetch(ctx, steps, actPull); err != nil {
		return err
	}
	changes := map[string][]byte{}
	for i := range steps {
		s := &steps[i]
		switch s.act {
		case actPull:
			if s.remote == nil || s.remote.Deleted {
				changes[s.path] = nil
			} else {
				changes[s.path] = s.data
			}
			rep.Pulled = append(rep.Pulled, s.path)
		case actMerge:
			changes[s.path] = s.data
			rep.Merged = append(rep.Merged, s.path)
		case actDedup:
			if s.local != nil {
				changes[s.path] = nil
				rep.Pulled = append(rep.Pulled, s.path)
			}
			rep.Pushed = append(rep.Pushed, s.path)
		case actCopy, actPush:
			rep.Pushed = append(rep.Pushed, s.path)
		}
	}
	if len(changes) == 0 {
		return nil
	}
	// Downloads can take minutes. Recheck only destinations, so unrelated
	// edits can still be published on the next run. Leave the old base on
	// mismatch and let the next plan reconcile both versions.
	fresh, err := e.Source.Snapshot(ctx)
	if err != nil {
		return err
	}
	for _, s := range steps {
		if s.act != actPull && s.act != actMerge && !(s.act == actDedup && s.local != nil) {
			continue
		}
		it, exists := fresh[s.path]
		if exists != (s.local != nil) || (exists && !bytes.Equal(it.Data, s.local.Data)) || (e.Wanted != nil && !e.Wanted(s.path)) {
			return fmt.Errorf("local data changed during sync: %s; retry sync", s.path)
		}
	}
	return e.Source.Apply(ctx, changes)
}

func (e *Engine) deviceName(id string) string { return e.cur.DeviceName(id) }

// DeviceName is the name of a device in the manifest, else its ID.
func (m Manifest) DeviceName(id string) string {
	if d, ok := m.Devices[id]; ok {
		return d.DisplayName()
	}
	if r, ok := m.Removed[id]; ok && r.Name != "" {
		return r.Name
	}
	return id
}

func (m Manifest) recordedDeletion(p string) bool {
	for i := len(m.Activity) - 1; i >= 0; i-- {
		for _, ch := range m.Activity[i].Changes {
			if ch.Path == p {
				return ch.Deleted
			}
		}
	}
	return false
}

// Unknown dates (including a Unix epoch placeholder) are not evidence of age.
func gcCandidate(info webdav.Info, now time.Time) bool {
	hash, ok := strings.CutSuffix(info.Name, ".bin")
	return ok && objectHash.MatchString(hash) && !info.IsDir && info.ModTime.After(time.Unix(0, 0)) &&
		now.Sub(info.ModTime) >= 24*time.Hour
}

// maybeGC deletes objects nothing refers to, once a day.
func (e *Engine) maybeGC(ctx context.Context, m Manifest) {
	if e.now().Sub(e.State.LastGC) < 24*time.Hour {
		return
	}
	e.State.LastGC = e.now()
	used := map[string]bool{}
	for _, en := range m.Entries {
		if en.Hash != "" {
			used[en.Hash+".bin"] = true
		}
	}
	infos, err := e.Client.List(ctx, e.p("objects"))
	if err != nil {
		return
	}
	// Bound maintenance requests even on very large or hostile listings.
	var targets []webdav.Info
	var l *heldLease
	for _, info := range infos {
		if used[info.Name] || !gcCandidate(info, e.now()) || webdav.StrongETag(info.ETag) == "" {
			continue
		}
		if l == nil {
			l, err = e.lock(ctx)
			if err != nil {
				return
			}
			defer l.release()
			if !e.Keys.Plain() {
				meta, _, err := e.lockedVault(l)
				if err != nil || meta.KeyID != e.Keys.ID || meta.Plain() {
					return
				}
			}
		}
		// A fast client must not collect a new upload still awaiting its
		// manifest. Compare DAV Last-Modified with DAV Date, not local time.
		if !gcCandidate(info, l.serverTime) {
			continue
		}
		targets = append(targets, info)
		if len(targets) == 32 {
			break
		}
	}
	if len(targets) != 0 {
		e.collectObjects(l, m, targets)
	}
}

// Devices returns the devices that synced with the vault.
func (e *Engine) Devices(ctx context.Context) (map[string]Device, error) {
	m, err := e.Manifest(ctx)
	if err != nil {
		return nil, err
	}
	return m.Devices, nil
}

// Manifest reads the manifest on the server.
func (e *Engine) Manifest(ctx context.Context) (Manifest, error) {
	rm, err := e.fetchManifest(ctx)
	if err != nil {
		return Manifest{}, err
	}
	return rm.m, nil
}

// UpdateManifest changes the manifest on the server with fn, starting over
// when another device writes it in between.
func (e *Engine) UpdateManifest(ctx context.Context, fn func(m *Manifest) error) error {
	for attempt := 0; attempt < 5; attempt++ {
		rm, err := e.fetchManifest(ctx)
		if err != nil {
			return err
		}
		if !rm.exists {
			return errors.New("the vault has no manifest yet: sync first")
		}
		if rm.m.KeyID != "" && rm.m.KeyID != e.Keys.ID {
			return errors.New("sync first: the vault's key changed")
		}
		if err := e.checkRevision(rm); err != nil {
			return err
		}
		next := rm.m.clone()
		if err := fn(&next); err != nil {
			return err
		}
		next.Seq++
		next.Updated, next.Writer = e.now().UTC(), e.State.DeviceID
		ok, err := e.writeManifest(ctx, rm, next)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return errors.New("other devices kept changing the server; try again")
}

// RenameDevice gives a device a name of the user's, "" for its own.
func (e *Engine) RenameDevice(ctx context.Context, id, label string) error {
	label = strings.TrimSpace(label)
	unchanged := errors.New("unchanged device label")
	err := e.UpdateManifest(ctx, func(m *Manifest) error {
		d, ok := m.Devices[id]
		if !ok {
			return errors.New("no such device")
		}
		if d.Label == label {
			return unchanged
		}
		d.Label = label
		m.Devices[id] = d
		m.addActivity(Activity{At: e.now().UTC(), Device: e.State.DeviceID, Kind: "rename", Target: id, Detail: label})
		return nil
	})
	if err == unchanged {
		return nil
	}
	return err
}

// RemoveDevice takes devices out of the vault: they leave the list and
// stop syncing when they next try. The paths given are deleted with them,
// such as the data only they wrote. Their copy of the key still opens what
// they have seen; Rotate takes that away too.
func (e *Engine) RemoveDevice(ctx context.Context, ids []string, paths []string) error {
	var committed Manifest
	err := e.UpdateManifest(ctx, func(m *Manifest) error {
		e.removeFrom(m, ids, paths)
		committed = *m
		return nil
	})
	if err != nil {
		return err
	}
	return e.applyRemovedUsage(ctx, committed, nil, nil)
}

// Other devices' usage files are mirrors, not editable data. A verified
// removal AND a tombstone authorize deleting the mirror even when the user
// disabled stats on the device that requested removal. Never acknowledge
// the tombstone before Apply succeeds: a leftover file would look new.
func (e *Engine) applyRemovedUsage(ctx context.Context, m Manifest, local map[string]Item, hashes map[string]string) error {
	var changes map[string][]byte
	for id, removal := range m.Removed {
		p := "usage/" + id
		en := m.Entries[p]
		if removal.By != e.State.DeviceID || id == e.State.DeviceID || !en.Deleted {
			continue
		}
		b := e.State.Base[p]
		if _, present := local[p]; !present && b.Deleted && b.Clock.Equal(en.Clock) {
			continue
		}
		if changes == nil {
			changes = make(map[string][]byte)
		}
		changes[p] = nil
	}
	if len(changes) == 0 {
		return nil
	}
	if err := e.Source.Apply(ctx, changes); err != nil {
		return err
	}
	if e.State.Base == nil {
		e.State.Base = make(map[string]Entry)
	}
	for p := range changes {
		e.State.Base[p] = m.Entries[p]
		delete(e.State.BaseData, p)
		delete(e.State.Resolutions, p)
		delete(e.State.PendingCopies, p)
		delete(local, p)
		delete(hashes, p)
	}
	e.State.Conflicts = slices.DeleteFunc(e.State.Conflicts, func(c Conflict) bool {
		_, removed := changes[c.Path]
		return removed
	})
	return nil
}

func (e *Engine) removeFrom(m *Manifest, ids []string, paths []string) {
	now := e.now().UTC()
	for _, id := range ids {
		if id == e.State.DeviceID {
			continue
		}
		d := m.Devices[id]
		delete(m.Devices, id)
		m.Removed[id] = Removal{At: now, By: e.State.DeviceID, Name: d.DisplayName()}
		m.addActivity(Activity{At: now, Device: e.State.DeviceID, Kind: "remove", Target: id, Detail: d.DisplayName()})
	}
	for _, p := range paths {
		en, ok := m.Entries[p]
		if !ok {
			// An explicit device removal also retires its statistics when
			// this server never saw them (for example after a rebuild).
			id, usage := strings.CutPrefix(p, "usage/")
			if !usage || id == e.State.DeviceID || !slices.Contains(ids, id) {
				continue
			}
			en = e.State.Base[p]
		} else if en.Deleted {
			continue
		}
		m.Entries[p] = Entry{Device: e.State.DeviceID, Clock: en.Clock.Inc(e.State.DeviceID), Modified: now, Deleted: true, Label: en.Label}
	}
}

// Resolve records the user's choice for a conflict, applied at the next
// sync.
func (s *State) Resolve(path, choice string) error {
	switch choice {
	case KeepLocal, KeepRemote, KeepBoth:
	default:
		return fmt.Errorf("unknown resolution %q", choice)
	}
	if s.Resolutions == nil {
		s.Resolutions = map[string]string{}
	}
	s.Resolutions[path] = choice
	return nil
}

// ---- Snapshots ----

// Snapshot is a full copy of the data.
type Snapshot struct {
	Created time.Time         `json:"created"`
	Device  string            `json:"device"`
	OS      string            `json:"os"`
	Version string            `json:"version"`
	Files   map[string][]byte `json:"files"`
}

// BackupInfo describes a snapshot on the server or the device.
type BackupInfo struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	Created time.Time `json:"created"`
	Device  string    `json:"device"`
	Remote  bool      `json:"remote"`
}

// ParseBackupName reads the time and device of a backup's file name,
// <20060102-150405>-<device>.bin.
func ParseBackupName(name string) (time.Time, string) {
	base := strings.TrimSuffix(name, ".bin")
	if len(base) < 15 {
		return time.Time{}, ""
	}
	t, err := time.ParseInLocation("20060102-150405", base[:15], time.UTC)
	if err != nil {
		return time.Time{}, ""
	}
	return t, strings.TrimPrefix(base[15:], "-")
}

// BackupName names a backup of device at t.
func BackupName(t time.Time, device string) string {
	clean := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, device)
	return t.UTC().Format("20060102-150405") + "-" + clean + ".bin"
}

// UploadBackup stores a snapshot on the server and keeps the newest keep
// backups of this device.
func (e *Engine) UploadBackup(ctx context.Context, snap Snapshot, keep int) (string, error) {
	if err := e.Client.MkdirAll(ctx, e.p("backups")); err != nil {
		return "", err
	}
	name := BackupName(snap.Created, e.DeviceName)
	sealed, err := e.Keys.SealJSON(snap, "backup/"+name)
	if err != nil {
		return "", err
	}
	if _, err := e.Client.Put(ctx, e.p("backups", name), sealed, webdav.Condition{}); err != nil {
		return "", err
	}
	list, err := e.ListBackups(ctx)
	if err == nil && keep > 0 {
		_, me := ParseBackupName(BackupName(snap.Created, e.DeviceName))
		n := 0
		for _, b := range list { // newest first
			if b.Device != me {
				continue
			}
			if n++; n > keep {
				_ = e.Client.Delete(ctx, e.p("backups", b.Name), "")
			}
		}
	}
	return name, nil
}

// ListBackups lists the backups on the server, newest first.
func (e *Engine) ListBackups(ctx context.Context) ([]BackupInfo, error) {
	infos, err := e.Client.List(ctx, e.p("backups"))
	if errors.Is(err, webdav.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []BackupInfo
	for _, info := range infos {
		if info.IsDir || !strings.HasSuffix(info.Name, ".bin") {
			continue
		}
		t, dev := ParseBackupName(info.Name)
		out = append(out, BackupInfo{Name: info.Name, Size: info.Size, Created: t, Device: dev, Remote: true})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// DownloadBackup reads a backup from the server.
func (e *Engine) DownloadBackup(ctx context.Context, name string) (Snapshot, error) {
	if strings.ContainsAny(name, `/\`) {
		return Snapshot{}, errors.New("invalid backup name")
	}
	data, _, err := e.Client.Get(ctx, e.p("backups", name))
	if err != nil {
		return Snapshot{}, err
	}
	var snap Snapshot
	err = e.Keys.OpenJSON(data, "backup/"+name, &snap)
	return snap, err
}

// DeleteBackup deletes a backup from the server.
func (e *Engine) DeleteBackup(ctx context.Context, name string) error {
	if strings.ContainsAny(name, `/\`) {
		return errors.New("invalid backup name")
	}
	return e.Client.Delete(ctx, e.p("backups", name), "")
}

// Current is the manifest of the last sync, as it was written or read.
func (e *Engine) Current() Manifest { return e.cur }
