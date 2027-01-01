package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"

	"github.com/mygo-clash/mygo-clash/internal/cloudsync"
	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/webdav"
)

// Secrets of sync, in the sealed secret store.
const (
	secretSyncPassword = "sync.password"
	secretSyncKey      = "sync.key"
	secretSyncTarget   = "sync.target" // sealed in the same atomic write as password and key
	// secretSyncIdentity is the device's key pair, to which other devices
	// seal a new vault key when they replace it.
	secretSyncIdentity = "sync.identity"
)

// usagePrefix is the path of each device's traffic statistics.
const usagePrefix = "usage/"

// SyncStatus is the state of sync.
type SyncStatus struct {
	Configured bool                 `json:"configured"`
	Enabled    bool                 `json:"enabled"`
	Running    bool                 `json:"running"`
	Pending    bool                 `json:"pending"`
	LastSync   time.Time            `json:"lastSync,omitzero"`
	LastError  string               `json:"lastError,omitempty"`
	Conflicts  []cloudsync.Conflict `json:"conflicts"`
	Devices    int                  `json:"devices"`
	DeviceID   string               `json:"deviceId"`
	DeviceName string               `json:"deviceName"`
	KeyID      string               `json:"keyId,omitempty"`
	// Plain is set when the vault on the server is not encrypted.
	Plain    bool              `json:"plain"`
	Report   *cloudsync.Report `json:"report,omitempty"`
	NextSync time.Time         `json:"nextSync,omitzero"`
	Labels   map[string]string `json:"labels"`
	// NeedPassphrase is set when another device replaced the vault's key
	// and this one needs the new passphrase to follow.
	NeedPassphrase bool `json:"needPassphrase,omitempty"`
	// RemovedBy names the device that removed this one from sync, after
	// it was; "?" when it is not known.
	RemovedBy string `json:"removedBy,omitempty"`
}

type syncer struct {
	a *App

	// Account changes exclude all DAV operations, including overview and backups.
	account             sync.RWMutex
	mu                  sync.Mutex
	stateErr            error // sticky until restart: never overwrite unreadable state
	saveErr             error // retry only the last committed state, never a failed account change
	state               *cloudsync.State
	status              SyncStatus
	running             bool
	changes             uint64
	cancel              context.CancelFunc
	trigger             chan string
	nextAuto            time.Time
	failures            int
	cache               cloudsync.ManifestCache
	cacheURL, cacheUser string
	lastManifest        cloudsync.Manifest
	ident               *cloudsync.Identity
	// names are the names of the vault's devices at the last sync.
	names map[string]string
}

const syncStateLabel = "sync/state"

func newSyncer(a *App) *syncer {
	s := &syncer{a: a, state: &cloudsync.State{}}
	data, err := a.sealer.ReadFile(s.statePath(), syncStateLabel)
	if errors.Is(err, os.ErrNotExist) {
		// A dangling link is not a missing state file.
		if _, statErr := os.Lstat(s.statePath()); errors.Is(statErr, os.ErrNotExist) {
			id := strings.ToLower(base64.RawURLEncoding.EncodeToString(secure.RandomBytes(6)))
			s.state.DeviceID = id
			s.commitLocked(s.state)
			return s
		}
	}
	var state cloudsync.State
	if err == nil {
		err = json.Unmarshal(data, &state)
		if err == nil && strings.TrimSpace(state.DeviceID) == "" {
			err = errors.New("missing device ID")
		}
	}
	if err != nil {
		s.stateErr = fmt.Errorf("read sync state: %w", err)
		log.Print(s.stateErr)
	} else {
		if maxRetry := time.Now().Add(24 * time.Hour); state.RetryAt.After(maxRetry) {
			state.RetryAt = maxRetry
		}
		s.state = &state
	}
	return s
}

func (s *syncer) statePath() string { return filepath.Join(s.a.dirs.Sync, "state.bin") }

func (s *syncer) commitLocked(next *cloudsync.State) error {
	if s.stateErr != nil {
		return s.stateErr
	}
	data, err := json.Marshal(next)
	if err == nil {
		err = s.a.sealer.WriteFile(s.statePath(), data, syncStateLabel)
	}
	if err != nil {
		s.saveErr = fmt.Errorf("save sync state: %w", err)
		log.Print(s.saveErr)
		return s.saveErr
	}
	s.saveErr = nil
	s.state = next
	return nil
}

func (s *syncer) checkState() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveErr != nil && s.stateErr == nil {
		return s.commitLocked(s.state)
	}
	return s.stateErr
}

func (s *syncer) enter() error {
	if !s.account.TryRLock() {
		return errors.New(tr(s.a, "syncBusy"))
	}
	if err := s.checkState(); err != nil {
		s.account.RUnlock()
		return err
	}
	return nil
}

func (s *syncer) deviceName() string {
	h, _ := os.Hostname()
	h = strings.TrimSuffix(h, ".local")
	if h == "" {
		h = runtime.GOOS
	}
	return h
}

func (s *syncer) configured() bool {
	if s.checkState() != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hasCredentials()
}

// Keep the account's endpoint and trust policy beside the credentials. If
// the process stops between replacing secrets and persisting settings, the
// old server must never receive the new password (or vice versa).
func syncTarget(st config.Sync) string {
	data, _ := json.Marshal([]any{st.URL, st.Username, st.Dir, st.AllowInsecure, st.PinnedKey})
	return string(data)
}

func (a *App) syncCredentials(st config.Sync) (password, key string, err error) {
	if a.secrets == nil {
		return "", "", errors.New("sync credentials unavailable")
	}
	values := a.secrets.Snapshot(secretSyncTarget, secretSyncPassword, secretSyncKey)
	if target := values[secretSyncTarget]; target != "" && target != syncTarget(st) {
		return "", "", errors.New("sync account changed during setup; reconnect to verify the server")
	}
	// Older devices have no binding yet. The next explicit setup writes it.
	return values[secretSyncPassword], values[secretSyncKey], nil
}

// Caller holds s.mu. State is installed first, then credentials, then
// settings. Both intermediate combinations are unusable after a restart.
func (s *syncer) boundCredentials(st config.Sync) (string, string, error) {
	if target := s.state.AccountTarget; target != "" && target != syncTarget(st) {
		return "", "", errors.New("sync account setup was interrupted; reconnect to verify the server")
	}
	return s.a.syncCredentials(st)
}

func (s *syncer) hasCredentials() bool {
	st := s.a.settings.Get().Sync
	if st.URL == "" {
		return false
	}
	_, key, err := s.boundCredentials(st)
	return err == nil && key != ""
}

// statusSnapshot returns the status, up to date.
func (s *syncer) statusSnapshot() SyncStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.a.settings.Get().Sync
	out := s.status
	out.Configured = s.hasCredentials()
	out.Enabled = st.Enabled && out.Configured
	out.Running = s.running
	out.LastSync, out.LastError = s.state.LastSync, s.state.LastError
	out.Conflicts = slices.Clone(s.state.Conflicts)
	if out.Conflicts == nil {
		out.Conflicts = []cloudsync.Conflict{}
	}
	out.DeviceID, out.DeviceName, out.KeyID = s.state.DeviceID, s.deviceName(), s.state.KeyID
	if err := errors.Join(s.stateErr, s.saveErr); err != nil {
		out.LastError = err.Error()
		out.Enabled, out.NeedPassphrase = false, false
	} else if k, err := s.savedKeys(); err == nil {
		out.Plain = k.Plain()
	} else if _, _, boundErr := s.boundCredentials(st); boundErr != nil {
		out.LastError = boundErr.Error()
	}
	out.Labels = s.labels()
	if out.Report != nil {
		for p, l := range out.Report.Labels {
			out.Labels[p] = l
		}
	}
	if out.Enabled && st.IntervalMinutes > 0 && !out.LastSync.IsZero() {
		out.NextSync = out.LastSync.Add(time.Duration(st.IntervalMinutes) * time.Minute)
		if after := s.autoAfterLocked(); after.After(out.NextSync) {
			out.NextSync = after
		}
	}
	return out
}

// labels names the paths of conflicts for people.
func (s *syncer) labels() map[string]string {
	out := map[string]string{}
	for _, c := range s.state.Conflicts {
		out[c.Path] = s.label(c.Path)
	}
	return out
}

func (s *syncer) label(path string) string {
	if uid, ok := strings.CutPrefix(path, "profiles/item/"); ok {
		if p, err := s.a.profiles.Get(uid); err == nil {
			return p.Name
		}
	}
	return path
}

func (s *syncer) broadcast() {
	_ = SyncEvent.Broadcast(s.statusSnapshot())
	s.a.main.refresh()
}

// client returns a WebDAV client of the settings.
func (s *syncer) client(st config.Sync, password string) (*webdav.Client, error) {
	return webdav.New(st.URL, st.Username, password, webdav.Options{AllowInsecure: st.AllowInsecure, PinnedKey: st.PinnedKey})
}

func (s *syncer) deviceID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.DeviceID
}

// deviceNames are the names of the vault's devices at the last sync, by ID.
func (s *syncer) deviceNames() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.names
}

// identity returns the device's key pair, made on first use; nil when the
// secret store cannot keep one.
func (s *syncer) identity() *cloudsync.Identity {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ident != nil {
		return s.ident
	}
	if raw, err := base64.StdEncoding.DecodeString(s.a.secrets.Get(secretSyncIdentity)); err == nil && len(raw) > 0 {
		if id, err := cloudsync.IdentityFromRaw(raw); err == nil {
			s.ident = id
			return id
		}
	}
	id := cloudsync.NewIdentity()
	if err := s.a.secrets.Set(secretSyncIdentity, base64.StdEncoding.EncodeToString(id.Raw())); err != nil {
		log.Printf("sync: keep the device key: %v", err)
		return nil
	}
	s.ident = id
	return id
}

// keepKeys saves the vault's keys.
func (s *syncer) keepKeys(k *cloudsync.Keys) error {
	return s.a.secrets.Set(secretSyncKey, base64.StdEncoding.EncodeToString(k.Raw()))
}

// syncLabel names a path for the activity of the vault: profiles by name;
// the interface names the others.
func syncLabel(path string, data []byte) string {
	if strings.HasPrefix(path, itemPrefix) {
		var it itemFile
		if json.Unmarshal(data, &it) == nil {
			return it.Meta.Name
		}
	}
	return ""
}

// keys returns the vault's keys this device keeps.
func (s *syncer) keys() (*cloudsync.Keys, error) {
	if err := s.checkState(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.savedKeys()
}

func (s *syncer) savedKeys() (*cloudsync.Keys, error) {
	_, value, err := s.boundCredentials(s.a.settings.Get().Sync)
	if err != nil {
		return nil, err
	}
	return s.decodeKeys(value)
}

func (s *syncer) decodeKeys(value string) (*cloudsync.Keys, error) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(raw) == 0 {
		return nil, errors.New(tr(s.a, "syncNotSetUp"))
	}
	return cloudsync.KeysFromRaw(raw)
}

func (s *syncer) engine() (*cloudsync.Engine, error) {
	if err := s.checkState(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	st := s.a.settings.Get()
	password, encoded, err := s.boundCredentials(st.Sync)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	keys, err := s.decodeKeys(encoded)
	if err != nil {
		return nil, err
	}
	c, err := s.client(st.Sync, password)
	if err != nil {
		return nil, err
	}
	self := cloudsync.Device{Version: Version, Arch: runtime.GOARCH, Machine: machineID(), Tailnet: s.a.nudge.address()}
	ident := s.identity()
	if ident != nil {
		self.PubKey = ident.Public()
	}
	src := appSource{a: s.a, held: make(map[string]bool), ignored: make(map[string]bool), projected: make(map[string]projectedRefresh), heldURLs: make(map[string]string)}
	src.syncCats = src.categories()
	return &cloudsync.Engine{
		Client: c, Dir: st.Sync.Dir, Keys: keys, Source: src,
		Policy: st.Sync.ConflictPolicy, DeviceName: s.deviceName(),
		Mergeable: func(p string) bool {
			return p == "settings" || p == "dns" || p == "tailscale" || strings.HasPrefix(p, itemPrefix)
		},
		Wanted: src.wanted, InspectItem: src.inspectItem, FilterItems: src.filterItems, Duplicates: subscriptionDuplicates,
		HoldUnavailable: func(path string) { src.ignored[path], src.ignored[pathOrder] = true, true },
		Self:            self, Identity: ident, Label: syncLabel, OnKeys: s.keepKeys,
	}, nil
}

// withEngine runs fn on an engine with a copy of the state, which replaces
// the state when fn is done, as a sync does; no sync runs meanwhile.
func (s *syncer) withEngine(fn func(eng *cloudsync.Engine) error) error {
	if err := s.enter(); err != nil {
		return err
	}
	defer s.account.RUnlock()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(tr(s.a, "syncBusy"))
	}
	s.running = true
	s.mu.Unlock()
	s.broadcast()
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
		s.broadcast()
	}()
	eng, err := s.engine()
	if err != nil {
		return err
	}
	s.mu.Lock()
	work := cloneState(s.state)
	s.mu.Unlock()
	eng.State = work
	defer eng.Client.CloseIdleConnections()
	defer s.recordDAV("device-management", eng)
	err = fn(eng)
	s.mu.Lock()
	if s.state.RetryAt.After(work.RetryAt) {
		work.RetryAt = s.state.RetryAt
	}
	saveErr := s.commitLocked(work)
	s.mu.Unlock()
	return errors.Join(err, saveErr)
}

// Ignore timestamps and display-name changes. Restoring a saved state can
// also change time.Time's location and monotonic fields between attempts.
func newSyncConflicts(before, after []cloudsync.Conflict) bool {
	if len(after) == 0 {
		return false
	}
	known := make(map[string]cloudsync.Conflict, len(before))
	for _, c := range before {
		known[c.Path] = c
	}
	for _, c := range after {
		prev, ok := known[c.Path]
		if !ok || prev.RemoteHash != c.RemoteHash || prev.LocalHash != c.LocalHash || prev.RemoteDeleted != c.RemoteDeleted || prev.LocalDeleted != c.LocalDeleted {
			return true
		}
	}
	return false
}

// run syncs now.
func (s *syncer) run(ctx context.Context) (cloudsync.Report, error) {
	return s.runReason(ctx, "manual")
}

func (s *syncer) runReason(ctx context.Context, reason string) (cloudsync.Report, error) {
	if err := s.enter(); err != nil {
		return cloudsync.Report{}, err
	}
	defer s.account.RUnlock()
	s.mu.Lock()
	st := s.a.settings.Get().Sync
	if reason != "manual" && (ctx.Err() != nil || !autoSync(st) || time.Now().Before(s.autoAfterLocked())) {
		s.mu.Unlock()
		return cloudsync.Report{}, nil
	}
	generation := s.changes
	if s.running {
		s.mu.Unlock()
		return cloudsync.Report{}, errors.New(tr(s.a, "syncBusy"))
	}
	s.running = true
	s.mu.Unlock()
	s.broadcast()
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
		s.broadcast()
	}()
	eng, err := s.engine()
	if err != nil {
		return cloudsync.Report{}, err
	}
	defer eng.Client.CloseIdleConnections()
	// The engine works on a copy, which replaces the state when it is done:
	// the status reads the state meanwhile.
	s.mu.Lock()
	work := cloneState(s.state)
	if s.cacheURL == st.URL && s.cacheUser == st.Username {
		eng.Cache = s.cache
	}
	s.mu.Unlock()
	eng.State = work
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	started := time.Now()
	rep, err := eng.Sync(ctx)
	requests, up, down := eng.Client.Traffic()
	retryAt := eng.Client.RetryAt()
	log.Printf("WebDAV sync trigger=%s requests=%d uploaded_bytes=%d downloaded_bytes=%d conflicts=%d retries=%d success=%t cooldown=%s", reason, requests, up, down, len(rep.Conflicts), rep.Retries, err == nil, max(time.Duration(0), time.Until(retryAt)).Round(time.Second))
	var removed *cloudsync.RemovedError
	s.mu.Lock()
	// A limit encountered while fetching the overview takes precedence over
	// a concurrent sync's older state, including a successful sync.
	if until := s.state.RetryAt; until.After(work.RetryAt) && until.After(retryAt) {
		retryAt = until
	}
	completed := err == nil || rep.Partial
	newConflict := completed && newSyncConflicts(s.state.Conflicts, rep.Conflicts)
	before, status := s.state, s.status
	s.state = work
	s.cache, s.cacheURL, s.cacheUser = eng.Cache, st.URL, st.Username
	s.noteResultLocked(err, retryAt)
	ev := cloudsync.Event{At: started, Duration: time.Since(started).Milliseconds()}
	if err != nil {
		s.state.LastError = err.Error()
		ev.Error = err.Error()
		s.status.NeedPassphrase = errors.Is(err, cloudsync.ErrKeyReplaced)
	}
	// A partial result has verified changes and a saved conflict set,
	// unlike an error returned while planning or applying local data.
	if completed {
		s.status.Pending = rep.Partial || generation != s.changes
		s.lastManifest = eng.Current()
		s.status.Report = &rep
		s.status.Devices = rep.Devices
		s.status.NeedPassphrase = false
		label := func(p string) string {
			if l := rep.Labels[p]; l != "" {
				return p + "\x00" + l
			}
			return p
		}
		for _, p := range rep.Pushed {
			ev.Pushed = append(ev.Pushed, label(p))
		}
		for _, p := range rep.Pulled {
			ev.Pulled = append(ev.Pulled, label(p))
		}
		for _, p := range rep.Merged {
			ev.Merged = append(ev.Merged, label(p))
		}
		ev.Conflicts = len(rep.Conflicts)
		s.names = map[string]string{}
		for id, d := range eng.Current().Devices {
			s.names[id] = d.DisplayName()
		}
	}
	// A sync that found nothing to do is not worth a line of the history.
	if err != nil || newConflict || len(ev.Pushed)+len(ev.Pulled)+len(ev.Merged) > 0 {
		s.state.Record(ev)
	}
	if saveErr := s.commitLocked(work); saveErr != nil {
		s.state, s.status = before, status
		s.clearCacheLocked()
		s.mu.Unlock()
		return rep, errors.Join(err, saveErr)
	}
	s.mu.Unlock()
	if errors.As(err, &removed) {
		return rep, errors.Join(err, s.removed(removed.By))
	}
	if errors.Is(err, cloudsync.ErrKeyReplaced) {
		s.a.notify(Notice{Level: "warning", Message: tr(s.a, "syncKeyReplaced"), Action: "open-sync", Page: "settings/sync", Important: true})
		return rep, err
	}
	if !completed {
		return rep, err
	}
	if len(rep.Pushed) > 0 || len(rep.Merged) > 0 {
		go s.a.nudge.tell(eng)
	}
	if newConflict {
		s.a.notify(Notice{Level: "warning", Message: fmt.Sprintf(tr(s.a, "syncConflicts"), len(rep.Conflicts)), Action: "open-sync", Page: "settings/sync"})
	}
	return rep, err
}

// removed turns sync off after another device removed this one, and
// forgets the vault's keys; the data stays.
func (s *syncer) removed(by string) error {
	if by == "" {
		by = "?"
	}
	next := &cloudsync.State{DeviceID: s.deviceID()}
	if err := s.replaceAccount(s.a.ctx, next, "", "", by, func(st *config.Sync) { st.Enabled = false }); err != nil {
		return err
	}
	msg := tr(s.a, "syncRemoved")
	if by != "?" {
		msg = fmt.Sprintf(tr(s.a, "syncRemovedBy"), by)
	}
	s.a.notify(Notice{Level: "warning", Message: msg, Page: "settings/sync", Important: true})
	s.broadcast()
	return nil
}

// appSource is the app's data, as sync sees it: settings, the DNS
// override, Tailscale's settings, and each profile and extension.
type appSource struct {
	a         *App
	held      map[string]bool             // snapshot holds, shared with Wanted; not used for backups
	ignored   map[string]bool             // unsupported remote items survive local rechecks
	syncCats  map[string]bool             // never enable a category absent from the snapshot
	heldURLs  map[string]string           // a private edit cannot compete with a different UID
	projected map[string]projectedRefresh // pins the original inactive download through Apply
}

type projectedRefresh struct {
	hold profiles.SyncHold
	base []byte
}

func (s appSource) applyItem(p *profiles.Profile, uid string, data []byte) error {
	if s.projected == nil {
		return s.a.profiles.UpsertItem(p, uid, data)
	} // explicit backup restore
	view := s.projected[uid]
	return s.a.profiles.ApplySyncedItem(p, uid, data, &view.hold, view.hold.Refresh && bytes.Equal(data, view.base))
}

const (
	pathSettings  = "settings"
	pathDNS       = "dns"
	pathTailscale = "tailscale"
	pathTSKey     = "tailscale/authkey"
	pathOrder     = "profiles/order"
	itemPrefix    = "profiles/item/"
)

// itemFile is a profile or extension as it syncs.
type itemFile struct {
	Meta    profiles.Profile `json:"meta"`
	Content []byte           `json:"content"`
}

// Older items may not record a size, and extensions can be deliberately
// empty. A profile, however, must always have a body.
func (it itemFile) valid(uid string) bool {
	if uid == "" || it.Meta.UID != uid || (it.Meta.Size != 0 && it.Meta.Size != len(it.Content)) {
		return false
	}
	if it.Meta.Type == profiles.TypeLocal || it.Meta.Type == profiles.TypeRemote {
		return len(bytes.TrimSpace(it.Content)) > 0
	}
	return knownItemType(it.Meta.Type)
}

func knownItemType(kind string) bool {
	switch kind {
	case profiles.TypeLocal, profiles.TypeRemote, profiles.TypeMerge, profiles.TypeScript, profiles.TypeRules, profiles.TypeGroups, profiles.TypeProxies:
		return true
	}
	return false
}

func globalSyncItem(uid string) bool {
	return uid == profiles.GlobalMerge || uid == profiles.GlobalRules || uid == profiles.GlobalScript
}

// Use the store's portable filename and reserved-name checks without
// depending on which items are already installed on this device.
func syncItemUID(uid string) bool {
	return globalSyncItem(uid) || profiles.ValidSyncUID(uid)
}

func (s appSource) filterItems(m cloudsync.Manifest, hints map[string]cloudsync.IgnoredProfile) {
	clear(s.ignored)
	for path, hint := range hints {
		r, ok := m.Entries[path]
		if ok && !r.Deleted && hint.Hash != "" && hint.Hash == r.Hash && hint.Kind != "" && !knownItemType(hint.Kind) && strings.HasPrefix(path, itemPrefix) {
			s.ignored[path], s.ignored[pathOrder] = true, true
		}
	}
}

// Item paths sort before profiles/order. A client unable to materialize a
// future kind must not publish its own incomplete ordering either.
func (s appSource) inspectItem(path string, local, remote []byte) (bool, string) {
	uid := strings.TrimPrefix(path, itemPrefix)
	// A future kind need not use today's encoding for the content field.
	var r struct {
		Meta struct {
			UID  string `json:"uid"`
			URL  string `json:"url"`
			Type string `json:"type"`
		} `json:"meta"`
	}
	if json.Unmarshal(remote, &r) != nil || r.Meta.UID != uid {
		return false, "" // malformed known items still fail normal validation
	}
	if r.Meta.Type == profiles.TypeRemote {
		if owner := s.heldURLs[strings.TrimSpace(r.Meta.URL)]; owner != "" && owner != uid {
			// No materialized copy means no baseline either. Reconsider
			// after confirmation, never tombstone the other device's copy.
			s.ignored[path], s.ignored[pathOrder] = true, true
			return false, ""
		}
	}
	if r.Meta.Type != "" && !knownItemType(r.Meta.Type) {
		s.ignored[path], s.ignored[pathOrder] = true, true
		return false, r.Meta.Type
	}
	// profiles.Open stamps each built-in template at installation time.
	// Adopt an otherwise byte-identical peer on first contact, including
	// legacy vaults, without suppressing edits or changing backup metadata.
	if !globalSyncItem(uid) || local == nil {
		return false, ""
	}
	var l, peer itemFile
	if json.Unmarshal(local, &l) != nil || json.Unmarshal(remote, &peer) != nil || !peer.valid(uid) {
		return false, ""
	}
	l.Meta.Updated = peer.Meta.Updated
	return bytes.Equal(canonical(l), remote), ""
}

// Use the bytes to be committed, not the local index: a no-op refresh and
// a quarantined download both advance only the device's timestamp. Validate
// every participant before allowing a duplicate to remove another item.
func subscriptionDuplicates(live map[string][]byte) (map[string]string, error) {
	byURL := map[string][]profiles.Profile{}
	for path, data := range live {
		var header struct {
			Meta profiles.Profile `json:"meta"`
		}
		if json.Unmarshal(data, &header) != nil || header.Meta.Type != profiles.TypeRemote {
			continue
		}
		p := header.Meta
		if url := strings.TrimSpace(p.URL); url != "" && path == itemPrefix+p.UID {
			byURL[url] = append(byURL[url], p)
		}
	}
	losers := map[string]string{}
	for _, group := range byURL {
		if len(group) < 2 {
			continue
		}
		winner := group[0]
		for _, p := range group {
			var it itemFile
			if json.Unmarshal(live[itemPrefix+p.UID], &it) != nil || !it.valid(p.UID) || profiles.CheckRemote(it.Content, p.URL) != nil {
				return nil, errors.New("invalid duplicate subscription")
			}
			winner = profiles.SameURLWinner(winner, p)
		}
		for _, p := range group {
			if p.UID != winner.UID {
				losers[itemPrefix+p.UID] = itemPrefix + winner.UID
			}
		}
	}
	return losers, nil
}

func canonical(v any) []byte {
	data, _ := json.Marshal(v)
	var m any
	_ = json.Unmarshal(data, &m)
	out, _ := json.MarshalIndent(m, "", "  ")
	return out
}

func (s appSource) categories() map[string]bool {
	if s.syncCats != nil {
		return s.syncCats
	}
	out := map[string]bool{}
	for _, c := range s.a.settings.Get().Sync.Categories {
		out[c] = true
	}
	return out
}

// wanted reports whether the categories of the settings include path.
func (s appSource) wanted(path string) bool {
	if s.held[path] || s.ignored[path] {
		return false
	}
	cats := s.categories()
	switch {
	case path == pathSettings:
		return cats["settings"]
	case path == pathDNS:
		return cats["dns"]
	case path == pathTailscale || path == pathTSKey:
		return cats["tailscale"]
	case path == pathOrder:
		return cats["profiles"]
	case strings.HasPrefix(path, itemPrefix):
		return cats["profiles"] && syncItemUID(strings.TrimPrefix(path, itemPrefix))
	case strings.HasPrefix(path, usagePrefix):
		id := strings.TrimPrefix(path, usagePrefix)
		return cats["stats"] && len(id) <= 250 && validateRemoteUsage(id, nil) == nil && strings.IndexFunc(id, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
		}) < 0
	}
	return false
}

func (s appSource) Snapshot(ctx context.Context) (map[string]cloudsync.Item, error) {
	sy := s.a.syncer
	sy.mu.Lock()
	base := sy.state.BaseData
	sy.mu.Unlock()
	return s.snapshotWithBase(s.categories(), base)
}

// Backups always include the latest fetch metadata, not the sync baseline.
func (s appSource) snapshot(cats map[string]bool) (map[string]cloudsync.Item, error) {
	return s.snapshotWithBase(cats, nil)
}

func (s appSource) snapshotWithBase(cats map[string]bool, base map[string][]byte) (map[string]cloudsync.Item, error) {
	out := map[string]cloudsync.Item{}
	st := s.a.settings.Get()
	mtime := time.Now()
	if fi, err := os.Stat(filepath.Join(s.a.dirs.Data, "settings.json")); err == nil {
		mtime = fi.ModTime()
	}
	if cats["settings"] {
		m := syncable(st)
		delete(m, "tailscale")
		out[pathSettings] = cloudsync.Item{Data: canonical(m), Modified: mtime}
	}
	if cats["dns"] {
		out[pathDNS] = cloudsync.Item{Data: canonical(st.DNS), Modified: mtime}
	}
	if cats["tailscale"] {
		out[pathTailscale] = cloudsync.Item{Data: canonical(syncable(st)["tailscale"]), Modified: mtime}
	}
	if cats["tailscale"] {
		if k, ok := s.a.sharedAuthKey(); ok {
			out[pathTSKey] = cloudsync.Item{Data: canonical(k), Modified: time.Unix(k.Updated, 0)}
		}
	}
	if cats["profiles"] {
		var b profiles.Bundle
		var err error
		if s.held != nil {
			var pending map[string]profiles.SyncHold
			b, pending, err = s.a.profiles.SyncView()
			if err != nil {
				return nil, err
			}
			// Exclude only unpublished IDs from order. A previously synced,
			// inactive download keeps receiving remote edits and tombstones
			// through its last accepted bytes, never the pending body.
			for uid, hold := range pending {
				path := itemPrefix + uid
				var prior itemFile
				raw := base[path]
				if !s.held[path] && s.projected != nil && hold.Refresh && len(raw) > 0 && json.Unmarshal(raw, &prior) == nil && prior.valid(uid) && prior.Meta.Type == profiles.TypeRemote && prior.Meta.URL == hold.Meta.URL {
					if _, exists := s.projected[uid]; !exists {
						s.projected[uid] = projectedRefresh{hold: hold, base: prior.Content}
					}
					if !prior.Meta.SameSyncProperties(hold.Meta) {
						prior.Meta.Name, prior.Meta.Desc, prior.Meta.Option = hold.Meta.Name, hold.Meta.Desc, hold.Meta.Option
						raw = canonical(prior)
					}
					out[path] = cloudsync.Item{Data: raw, Modified: time.Unix(prior.Meta.Updated, 0), ConflictContent: prior.Content}
					continue
				}
				s.held[path] = true
				if u := strings.TrimSpace(hold.Meta.URL); u != "" && s.heldURLs != nil {
					s.heldURLs[u] = uid
				}
			}
		} else {
			b, err = s.a.profiles.Export()
		}
		if err != nil {
			return nil, err
		}
		var order []string
		for _, p := range b.Index.Items {
			if s.held != nil && p.Type != "" && !knownItemType(p.Type) {
				s.held[itemPrefix+p.UID], s.held[pathOrder] = true, true
			}
			if s.held[itemPrefix+p.UID] {
				if len(base[itemPrefix+p.UID]) > 0 {
					order = append(order, p.UID)
				}
				continue
			}
			order = append(order, p.UID)
			if _, projected := out[itemPrefix+p.UID]; projected {
				continue
			}
			path, content := itemPrefix+p.UID, b.Contents[p.UID]
			// Export tolerates a missing file. Never publish that as an edit
			// or let an incomplete backup displace a good one.
			if !(itemFile{Meta: p, Content: content}).valid(p.UID) {
				return nil, fmt.Errorf("incomplete profile content: %s", p.UID)
			}
			// Reuse the exact wire bytes for a metadata-only refresh. This also
			// works for old vaults without an object rewrite on upgrade.
			var prior itemFile
			if raw := base[path]; p.Type == profiles.TypeRemote && len(raw) > 0 && json.Unmarshal(raw, &prior) == nil && prior.valid(p.UID) && p.SameSyncProperties(prior.Meta) && bytes.Equal(content, prior.Content) {
				out[path] = cloudsync.Item{Data: raw, Modified: time.Unix(prior.Meta.Updated, 0), ConflictContent: prior.Content}
				continue
			}
			p.Selected, p.LastError, p.Prev = nil, "", nil
			item := cloudsync.Item{Data: canonical(itemFile{Meta: p, Content: content}), Modified: time.Unix(p.Updated, 0)}
			if p.Type == profiles.TypeRemote {
				// Merge rejects differing bodies regardless of fetch metadata.
				item.ConflictContent = content
			}
			out[path] = item
		}
		if !s.held[pathOrder] {
			out[pathOrder] = cloudsync.Item{Data: canonical(order), Modified: mtime,
				Bootstrap: slices.Equal(order, []string{profiles.GlobalMerge, profiles.GlobalScript, profiles.GlobalRules})}
		}
	}
	if cats["stats"] {
		// This device's own, and the others' as they came: a path stays
		// unchanged here unless this device wrote it.
		data, updated, err := s.a.ownUsageSnapshot()
		if err != nil {
			// Omitting only this key would publish a deletion against the
			// previous baseline. Abort before planning any remote changes.
			return nil, fmt.Errorf("cannot snapshot local statistics: %w", err)
		}
		if int64(len(data)) > maxCachedRemoteBytes {
			return nil, errors.New("outgoing statistics exceed the snapshot limit")
		}
		out[usagePrefix+s.a.syncer.deviceID()] = cloudsync.Item{Data: data, Modified: updated}
		others, err := s.a.readRemoteUsage()
		if err != nil {
			return nil, err // an unreadable mirror is not a remote deletion
		}
		for p, data := range others {
			out[p] = cloudsync.Item{Data: data, Modified: mtime}
		}
	}
	return out, nil
}

func (s appSource) Apply(ctx context.Context, changes map[string][]byte) error {
	return s.apply(ctx, changes, nil)
}

func (s appSource) apply(ctx context.Context, changes map[string][]byte, local *backupRouting) error {
	var errs []error
	var order, remove []string
	var duplicates []profiles.Profile
	// Decode every item before writing, and defer destructive operations
	// until all replacements have committed. Map iteration order is random.
	items := make(map[string]itemFile)
	var incoming []profiles.Profile
	settingsPatch := map[string]any{}
	var key *sharedKey
	for path, data := range changes {
		switch {
		case strings.HasPrefix(path, itemPrefix):
			uid := strings.TrimPrefix(path, itemPrefix)
			if data == nil {
				remove = append(remove, uid)
				continue
			}
			var it itemFile
			if json.Unmarshal(data, &it) != nil || !it.valid(uid) {
				return errors.New("invalid profile in sync or backup")
			}
			// Reject a legacy empty or ambiguous subscription before it
			// overwrites the live file or displaces a same-URL sibling.
			if it.Meta.Type == profiles.TypeRemote && profiles.CheckRemote(it.Content, it.Meta.URL) != nil {
				return errors.New("invalid subscription in sync or backup")
			}
			items[uid] = it
			incoming = append(incoming, it.Meta)
		case path == pathOrder && data != nil:
			if err := json.Unmarshal(data, &order); err != nil || order == nil {
				return errors.New("invalid profile order")
			}
		case path == pathSettings && data != nil:
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil || m == nil {
				return errors.New("invalid settings in sync or backup")
			}
			stripDeviceSettings(m)
			if raw, exists := m["proxyChains"]; exists {
				b, _ := json.Marshal(raw)
				var remote []config.ProxyChain
				if err := json.Unmarshal(b, &remote); err != nil {
					return err
				}
				m["proxyChains"] = mergeGlobalChains(s.a.settings.Get().ProxyChains, remote)
			}
			mergeSyncable(settingsPatch, m)
		case path == pathTailscale && data != nil:
			var m map[string]any
			if err := json.Unmarshal(data, &m); err != nil || m == nil {
				return errors.New("invalid Tailscale settings")
			}
			mergeSyncable(settingsPatch, map[string]any{"tailscale": m})
		case path == pathTSKey && data != nil:
			if err := json.Unmarshal(data, &key); err != nil || key == nil || key.Key == "" {
				return errors.New("invalid shared key")
			}
		case path == pathDNS && data != nil:
			var d *config.DNS
			if err := json.Unmarshal(data, &d); err != nil || d == nil {
				return errors.New("invalid DNS settings")
			}
			settingsPatch["dns"] = *d
		case strings.HasPrefix(path, usagePrefix):
			if id := strings.TrimPrefix(path, usagePrefix); id != s.a.syncer.deviceID() {
				if err := validateRemoteUsage(id, data); err != nil {
					return err
				}
			}
		}
	}
	if len(incoming)+len(remove) > 0 {
		if err := s.a.profiles.ValidateSync(incoming, remove); err != nil {
			return err
		}
	}
	if local != nil {
		local.patch(settingsPatch)
	}
	var patch []byte
	if len(settingsPatch) > 0 {
		var err error
		patch, err = json.Marshal(settingsPatch)
		if err != nil {
			return err
		}
		if err := s.a.settings.ValidatePatch(patch); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for path, data := range changes {
		switch {
		case path == pathTSKey && key != nil:
			if err := s.a.secrets.Set(secretTSAuthKey, string(canonical(key))); err != nil {
				return err
			}
			s.a.ts.autoLogin(s.a.ts.current())
		case strings.HasPrefix(path, usagePrefix) && data != nil:
			if id := strings.TrimPrefix(path, usagePrefix); id != s.a.syncer.deviceID() {
				errs = append(errs, s.a.writeRemoteUsage(id, data))
			}
		case strings.HasPrefix(path, itemPrefix) && data != nil:
			uid := strings.TrimPrefix(path, itemPrefix)
			it := items[uid]
			// Sync already chose a winner using the final wire documents.
			// Standalone backup restore has no manifest or shared baseline.
			if s.projected == nil && it.Meta.Type == profiles.TypeRemote {
				if url := strings.TrimSpace(it.Meta.URL); url != "" {
					dups := s.a.profiles.SameURL(url, uid)
					// A tombstone cannot win: restore may replace a newer
					// local subscription with an older one under a different UID.
					dups = slices.DeleteFunc(dups, func(d profiles.Profile) bool {
						data, changed := changes[itemPrefix+d.UID]
						return changed && data == nil
					})
					winner := it.Meta
					for _, d := range dups {
						winner = profiles.SameURLWinner(winner, d)
					}
					if winner.UID != uid {
						continue
					}
					duplicates = append(duplicates, dups...)
				}
			}
			if local, err := s.a.profiles.Get(uid); err == nil {
				// Selections and the previous version stay the device's.
				it.Meta.Selected, it.Meta.Prev = local.Selected, local.Prev
			}
			errs = append(errs, s.applyItem(&it.Meta, uid, it.Content))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if patch != nil {
		if _, err := s.a.changeSettings(from(ctx, "sync"), patch); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for path, data := range changes {
		if data != nil {
			continue
		}
		if path == pathTSKey {
			if err := s.a.secrets.Set(secretTSAuthKey, ""); err != nil {
				return err
			}
		}
		if id, ok := strings.CutPrefix(path, usagePrefix); ok && id != s.a.syncer.deviceID() {
			if err := s.a.writeRemoteUsage(id, nil); err != nil {
				return err
			}
		}
	}
	for _, d := range duplicates {
		// Another item in this batch may itself have replaced the loser.
		if _, pending := s.projected[d.UID]; pending || s.held[itemPrefix+d.UID] {
			continue // never deduplicate away a local, unconfirmed edit
		}
		if current, err := s.a.profiles.Get(d.UID); err != nil || current.URL != d.URL || current.Updated != d.Updated {
			continue
		}
		if err := s.a.profiles.DeleteFromSync(d.UID); err != nil {
			return err
		}
	}
	previous, _ := s.a.profiles.Current()
	for _, uid := range remove {
		if err := s.applyItem(nil, uid, nil); err != nil {
			return err
		}
	}
	if order != nil {
		if err := s.a.profiles.ReorderFromSync(order); err != nil {
			return err
		}
	}
	if _, ok := s.a.profiles.Current(); !ok && previous.Type == profiles.TypeRemote && previous.URL != "" {
		// A duplicate of the active feed was retired. Stay on the same
		// subscription rather than silently activating the first unrelated one.
		if matches := s.a.profiles.SameURL(previous.URL, ""); len(matches) == 1 && !s.held[itemPrefix+matches[0].UID] {
			if err := s.a.profiles.SetCurrentQuiet(matches[0].UID); err != nil {
				return err
			}
		}
	}
	if _, ok := s.a.profiles.Current(); !ok {
		for _, p := range s.a.profiles.List().Items {
			if p.IsProfile() {
				errs = append(errs, s.a.profiles.SetCurrentQuiet(p.UID))
				break
			}
		}
	}
	return errors.Join(errs...)
}

// Keep local rules at their previous priority when another device updates
// global rules. A remote setting cannot consent to replacing a local front.
func mergeGlobalChains(local, remote []config.ProxyChain) []config.ProxyChain {
	var globals, out []config.ProxyChain
	for _, r := range remote {
		if r.ProfileUID == "" {
			r.Replace = false
			globals = append(globals, r)
		}
	}
	for _, r := range local {
		if r.ProfileUID != "" {
			out = append(out, r)
		} else if len(globals) > 0 {
			out = append(out, globals[0])
			globals = globals[1:]
		}
	}
	return append(out, globals...)
}

// Mirror the outgoing device boundaries on input too. A null parent would
// reset local switches under JSON merge patch, even without an enabled key.
func stripDeviceSettings(settings map[string]any) {
	for key, value := range settings {
		if slices.ContainsFunc(deviceKeys, func(k string) bool { return strings.EqualFold(key, k) }) ||
			strings.EqualFold(key, "tailscale") || (key != "proxyChains" && strings.EqualFold(key, "proxyChains")) {
			delete(settings, key)
			continue
		}
		var fields []string
		switch {
		case strings.EqualFold(key, "clash"):
			fields = []string{"allowLan", "interface", "lanAuth", "controller"}
		case strings.EqualFold(key, "tun"):
			fields = []string{"enabled", "device"}
		case strings.EqualFold(key, "systemProxy"):
			fields = []string{"enabled", "guard", "guardInterval"}
		default:
			continue
		}
		if value == nil {
			delete(settings, key)
			continue
		}
		if group, ok := value.(map[string]any); ok {
			for field := range group {
				if slices.ContainsFunc(fields, func(f string) bool { return strings.EqualFold(f, field) }) {
					delete(group, field)
				}
			}
			if len(group) == 0 {
				delete(settings, key)
			}
		}
	}
}

// mergeSyncable writes the remote values of synced settings into a patch.
func mergeSyncable(dst, src map[string]any) {
	for k, v := range src {
		dst[k] = v
	}
}

func (s appSource) Merge(path string, base, local, remote []byte, preferRemote bool) ([]byte, bool) {
	if strings.HasPrefix(path, itemPrefix) {
		var l, r itemFile
		if json.Unmarshal(local, &l) != nil || json.Unmarshal(remote, &r) != nil {
			return nil, false
		}
		// Two devices refreshed the same subscription: both versions hold
		// the same content, and differ only in what the fetch reports (when
		// it ran, the traffic counted). There is nothing to choose between,
		// so merge the metadata; contents that differ are a real conflict.
		uid := strings.TrimPrefix(path, itemPrefix)
		if !l.valid(uid) || !r.valid(uid) || !bytes.Equal(l.Content, r.Content) {
			return nil, false
		}
		return cloudsync.MergeJSON(base, local, remote, preferRemote)
	}
	switch path {
	case pathSettings:
		// The engine uploads a successful merge directly, without taking a
		// new local snapshot. Don't propagate a legacy device's listener.
		merged, ok := cloudsync.MergeJSON(base, local, remote, preferRemote)
		var settings map[string]any
		if !ok || json.Unmarshal(merged, &settings) != nil || settings == nil {
			return nil, false
		}
		stripDeviceSettings(settings)
		return canonical(settings), true
	case pathDNS, pathTailscale:
		return cloudsync.MergeJSON(base, local, remote, preferRemote)
	}
	return nil, false
}

// KeepBoth keeps the server's version of a profile as a new profile.
func (s appSource) KeepBoth(ctx context.Context, path string, remote []byte, device string) (string, error) {
	uid, ok := strings.CutPrefix(path, itemPrefix)
	if !ok {
		return "", fmt.Errorf("%s cannot be kept twice", path)
	}
	var it itemFile
	if json.Unmarshal(remote, &it) != nil || !it.valid(uid) {
		return "", errors.New("invalid profile in sync conflict")
	}
	meta := it.Meta
	// The profile store may commit before sync state is saved. Retrying
	// that exact remote revision must find its copy, even after a crash.
	revision := sha256.Sum256(remote)
	meta.UID = fmt.Sprintf("c%x", revision[:16])
	meta.Name = fmt.Sprintf("%s (%s %s)", meta.Name, tr(s.a, "conflictFrom"), device)
	// Freeze a subscription: neither URL deduplication nor a later refresh
	// may replace the exact version the user chose to preserve.
	if meta.IsProfile() {
		meta.Type, meta.URL, meta.Home = profiles.TypeLocal, "", ""
		meta.Usage, meta.Suggested = nil, 0
	}
	meta.Option = profiles.Option{}
	meta.Selected, meta.LastError, meta.Prev = nil, "", nil
	if existing, err := s.a.profiles.Get(meta.UID); err == nil {
		body, err := s.a.profiles.Content(meta.UID)
		if err != nil {
			return "", err
		}
		if existing.Type != meta.Type || !bytes.Equal(body, it.Content) {
			return "", errors.New("the conflict copy was edited; refusing to replace it")
		}
		return itemPrefix + meta.UID, nil
	} else if !errors.Is(err, profiles.ErrNotFound) {
		return "", err
	}
	if err := s.a.profiles.UpsertItem(&meta, meta.UID, it.Content); err != nil {
		return "", err
	}
	return itemPrefix + meta.UID, nil
}

// ---- Backups ----

// Only sealed local backups and explicit password exports contain this
// record. Its absence means an older backup: keep the device's local rules.
const pathLocalRouting = "local/routing-v1"

type backupRouting struct {
	LANAuth    *config.LANAuth     `json:"lanAuth,omitempty"`
	Controller *config.Controller  `json:"controller,omitempty"`
	EasyTier   config.EasyTier     `json:"easyTier"`
	Sequences  []coreapi.Sequence  `json:"proxySequences"`
	Chains     []config.ProxyChain `json:"proxyChains"`
}

func (b backupRouting) patch(dst map[string]any) {
	// Patch is a merge, not a replacement. Explicitly clear omitted fields
	// (including an empty list of profiles) instead of keeping stale secrets.
	if b.LANAuth != nil && b.Controller != nil {
		clash, _ := dst["clash"].(map[string]any)
		if clash == nil {
			clash = make(map[string]any)
			dst["clash"] = clash
		}
		clash["lanAuth"], clash["controller"] = b.LANAuth, b.Controller
	}
	e := b.EasyTier
	dst["easyTier"] = map[string]any{
		"mode": e.Mode, "active": e.Active, "interface": e.Interface, "profiles": e.Profiles,
		"priority": e.Priority, "coexist": e.Coexist, "magicDNS": e.MagicDNS,
	}
	dst["proxySequences"], dst["proxyChains"] = b.Sequences, b.Chains
}

func (a *App) snapshotAll() (cloudsync.Snapshot, error) {
	snap, err := a.remoteSnapshot()
	if err != nil {
		return cloudsync.Snapshot{}, err
	}
	st := a.settings.Get()
	snap.Files[pathLocalRouting] = canonical(backupRouting{
		EasyTier: st.EasyTier, Sequences: st.ProxySequences, Chains: st.ProxyChains,
		LANAuth: &st.Clash.LANAuth, Controller: &st.Clash.Controller,
	})
	return snap, nil
}

func (a *App) remoteSnapshot() (cloudsync.Snapshot, error) {
	files, err := appSource{a: a}.snapshot(map[string]bool{"settings": true, "dns": true, "tailscale": true, "profiles": true})
	if err != nil {
		return cloudsync.Snapshot{}, err
	}
	snap := cloudsync.Snapshot{Created: time.Now().UTC(), Device: a.syncer.deviceName(), OS: runtime.GOOS, Version: Version, Files: map[string][]byte{}}
	for p, it := range files {
		snap.Files[p] = it.Data
	}
	return snap, nil
}

// restoreSnapshot replaces the app's data with a backup's.
func (a *App) restoreSnapshot(ctx context.Context, snap cloudsync.Snapshot) error {
	var local *backupRouting
	if raw, ok := snap.Files[pathLocalRouting]; ok {
		// Reject a damaged record before deleting or replacing profiles.
		if err := json.Unmarshal(raw, &local); err != nil || local == nil || local.EasyTier.Mode == "" {
			return errors.New("invalid local backup routing data")
		}
		st := a.settings.Get()
		st.EasyTier, st.ProxySequences, st.ProxyChains = local.EasyTier, local.Sequences, local.Chains
		if err := st.Normalize(); err != nil {
			return err
		}
	}
	changes := map[string][]byte{}
	for p, d := range snap.Files {
		// Only a sync delta can contain tombstones, never a backup.
		if len(d) == 0 {
			return errors.New("empty file in backup")
		}
		changes[p] = d
	}
	// Profiles the backup does not have are deleted.
	if data, ok := snap.Files[pathOrder]; ok {
		var order []string
		if err := json.Unmarshal(data, &order); err != nil || len(order) == 0 {
			return errors.New("incomplete profile order in backup")
		}
		for _, uid := range order {
			if len(snap.Files[itemPrefix+uid]) == 0 {
				return errors.New("missing profile in backup")
			}
		}
		for _, p := range a.profiles.List().Items {
			if _, keep := snap.Files[itemPrefix+p.UID]; !keep && p.UID != profiles.GlobalMerge && p.UID != profiles.GlobalScript && p.UID != profiles.GlobalRules {
				changes[itemPrefix+p.UID] = nil
			}
		}
	}
	if err := (appSource{a: a}).apply(ctx, changes, local); err != nil {
		return err
	}
	a.syncer.changed()
	return a.applyConfig(ctx)
}

const localBackupLabel = "backup/local"

func (a *App) localBackups() []cloudsync.BackupInfo {
	entries, _ := os.ReadDir(a.dirs.Backups)
	var out []cloudsync.BackupInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".bin") {
			continue
		}
		fi, err := e.Info()
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		t, dev := cloudsync.ParseBackupName(e.Name())
		if t.IsZero() {
			continue
		}
		out = append(out, cloudsync.BackupInfo{Name: e.Name(), Size: fi.Size(), Created: t, Device: dev})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Created.Equal(out[j].Created) {
			return out[i].Name > out[j].Name
		}
		return out[i].Created.After(out[j].Created)
	})
	return out
}

// createLocalBackup writes a backup to the device, sealed, keeping the
// newest of the settings' count.
func (a *App) createLocalBackup() (string, error) {
	snap, err := a.snapshotAll()
	if err != nil {
		return "", err
	}
	return a.saveLocalBackup(snap)
}

func (a *App) saveLocalBackup(snap cloudsync.Snapshot) (string, error) {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	data, err := json.Marshal(snap)
	if err != nil {
		return "", err
	}
	// Manual, scheduled and pre-update backups can land in the same second.
	base := cloudsync.BackupName(snap.Created, a.syncer.deviceName())
	name := base
	for i := 1; ; i++ {
		_, err := os.Lstat(filepath.Join(a.dirs.Backups, name))
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return "", err
		}
		name = fmt.Sprintf("%s_%06d.bin", strings.TrimSuffix(base, ".bin"), i)
	}
	if err := a.sealer.WriteFile(filepath.Join(a.dirs.Backups, name), data, localBackupLabel); err != nil {
		return "", err
	}
	keep := a.settings.Get().Backup.Keep
	// Never prune the snapshot just created, even after a clock rollback.
	for _, b := range a.localBackups() {
		if b.Name == name {
			continue
		}
		keep--
		if keep <= 0 {
			_ = os.Remove(filepath.Join(a.dirs.Backups, b.Name))
		}
	}
	return name, nil
}

func (a *App) readLocalBackup(name string) (cloudsync.Snapshot, error) {
	if strings.ContainsAny(name, `/\`) {
		return cloudsync.Snapshot{}, errors.New("invalid backup name")
	}
	data, err := a.sealer.ReadFile(filepath.Join(a.dirs.Backups, name), localBackupLabel)
	if err != nil {
		return cloudsync.Snapshot{}, err
	}
	var snap cloudsync.Snapshot
	return snap, json.Unmarshal(data, &snap)
}

// Sync is the sync and backup page.
type Sync struct{ a *App }

// SyncSetup sets sync up.
type SyncSetup struct {
	URL        string `json:"url"`
	Username   string `json:"username"`
	Password   string `json:"password"` // "" keeps the saved one only for the same target
	Dir        string `json:"dir"`
	Passphrase string `json:"passphrase"`
	// Plain creates a vault that is not encrypted; an existing vault
	// stays as it is.
	Plain         bool   `json:"plain"`
	AllowInsecure bool   `json:"allowInsecure"`
	PinnedKey     string `json:"pinnedKey"`
}

// SyncProbe is what a test of the server found.
type SyncProbe struct {
	Reachable bool `json:"reachable"`
	HasVault  bool `json:"hasVault"`
	// Plain is set when the vault found is not encrypted.
	Plain bool   `json:"plain"`
	Error string `json:"error,omitempty"`
	// Fingerprint and Trusted describe the server's key, for pinning one
	// that certificate authorities do not trust.
	Fingerprint string `json:"fingerprint,omitempty"`
	Trusted     bool   `json:"trusted"`
}

func (s Sync) setupClient(setup SyncSetup) (*webdav.Client, config.Sync, string, error) {
	saved := s.a.settings.Get().Sync
	st := saved
	st.URL, st.Username, st.AllowInsecure, st.PinnedKey = strings.TrimSpace(setup.URL), setup.Username, setup.AllowInsecure, setup.PinnedKey
	if d := strings.Trim(strings.TrimSpace(setup.Dir), "/"); d != "" {
		st.Dir = d
	}
	password := setup.Password
	if password == "" && st.SameTarget(saved) {
		password, _, _ = s.a.syncCredentials(st) // never reuse a credential for a different target
	}
	c, err := s.a.syncer.client(st, password)
	return c, st, password, err
}

// Probe tests a server without changing anything.
func (s Sync) Probe(ctx context.Context, setup SyncSetup) SyncProbe {
	var p SyncProbe
	if err := s.a.syncer.enter(); err != nil {
		p.Error = err.Error()
		return p
	}
	defer s.a.syncer.account.RUnlock()
	if strings.HasPrefix(setup.URL, "https://") {
		p.Fingerprint, p.Trusted, _ = webdav.ServerKey(ctx, setup.URL)
	}
	c, st, _, err := s.setupClient(setup)
	if err != nil {
		p.Error = err.Error()
		return p
	}
	defer c.CloseIdleConnections()
	if _, err := c.Stat(ctx, ""); err != nil && !errors.Is(err, webdav.ErrNotFound) {
		p.Error = err.Error()
		return p
	}
	p.Reachable = true
	if meta, err := cloudsync.ReadVault(ctx, c, st.Dir); err == nil {
		p.HasVault, p.Plain = true, meta.Plain()
	} else if !errors.Is(err, cloudsync.ErrNoVault) {
		p.Error = err.Error()
	}
	return p
}

// Setup connects to the server, opens its vault with the passphrase (or
// creates it), saves the credentials and turns sync on. It returns whether
// it created the vault.
func (s Sync) Setup(ctx context.Context, setup SyncSetup) (bool, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return false, err
	}
	sy := s.a.syncer
	if !sy.account.TryLock() {
		return false, errors.New(tr(s.a, "syncBusy"))
	}
	defer sy.account.Unlock()
	if err := sy.checkState(); err != nil {
		return false, err
	}
	c, st, password, err := s.setupClient(setup)
	if err != nil {
		return false, err
	}
	defer c.CloseIdleConnections()
	keys, created, err := cloudsync.OpenVault(ctx, c, st.Dir, setup.Passphrase, true, setup.Plain)
	if err != nil {
		return false, err
	}
	next, err := sy.join(ctx, &cloudsync.Engine{Client: c, Dir: st.Dir, Keys: keys})
	if err != nil {
		return created, err
	}
	if err := sy.replaceAccount(ctx, next, password, base64.StdEncoding.EncodeToString(keys.Raw()), "", func(cs *config.Sync) {
		cs.Enabled, cs.URL, cs.Username, cs.Dir = true, st.URL, st.Username, st.Dir
		cs.AllowInsecure, cs.PinnedKey = st.AllowInsecure, st.PinnedKey
	}); err != nil {
		return created, err
	}
	// The scheduler handles the initial sync, too. In manual mode connecting
	// to a vault is not permission to upload local data. Restart even if only
	// the saved credentials changed.
	s.a.syncer.start()
	return created, nil
}

// join prepares the state for joining the vault, which lifts an old
// removal of it. A device that lost its state (the app was installed again)
// takes the place of its old self, found by the computer and its name,
// instead of becoming another device.
func (s *syncer) join(ctx context.Context, eng *cloudsync.Engine) (*cloudsync.State, error) {
	m, err := eng.Manifest(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	me := s.state.DeviceID
	if _, known := m.Devices[me]; !known && len(s.state.Base) == 0 {
		if mid := machineID(); mid != "" {
			for id, d := range m.Devices {
				if d.Machine == mid && d.Name == s.deviceName() && d.OS == runtime.GOOS {
					log.Printf("sync: this device was %s before", id)
					me = id
					break
				}
			}
		}
	}
	next := &cloudsync.State{DeviceID: me, History: s.state.History}
	if me == s.state.DeviceID && s.state.KeyID == eng.Keys.ID {
		// The same vault again, as when the server's password changes.
		*next = *s.state
	}
	next.Joined = time.Now()
	return next, nil
}

// Keep the previous account intact on a failed write. Settings callbacks
// re-enter the syncer, so publish changes only after releasing mu.
func (s *syncer) replaceAccount(ctx context.Context, next *cloudsync.State, password, key, removedBy string, change func(*config.Sync)) error {
	s.mu.Lock()
	previous := s.state
	secrets := s.a.secrets
	prior := secrets.Snapshot(secretSyncPassword, secretSyncKey, secretSyncTarget)
	target := s.a.settings.Get().Sync
	change(&target)
	binding := ""
	if key != "" || password != "" {
		binding = syncTarget(target)
	}
	next.AccountTarget = binding
	if err := s.commitLocked(next); err != nil {
		s.mu.Unlock()
		return err
	}
	var old, cur config.Settings
	err := secrets.SetBatch(map[string]string{secretSyncPassword: password, secretSyncKey: key, secretSyncTarget: binding})
	if err == nil {
		old, cur, err = s.a.settings.Update(func(cs *config.Settings) { change(&cs.Sync) })
	}
	if err != nil {
		rollback := errors.Join(secrets.SetBatch(prior), s.commitLocked(previous))
		if rollback != nil {
			s.stateErr = fmt.Errorf("restore previous sync account: %w", rollback)
		}
		s.mu.Unlock()
		return errors.Join(err, rollback)
	}
	s.clearCacheLocked()
	s.status = SyncStatus{RemovedBy: removedBy}
	s.mu.Unlock()
	if next.KeyID == "" {
		s.a.clearRemoteUsage()
	}
	if err := s.a.settingsChanged(ctx, old, cur); err != nil {
		return err
	}
	s.broadcast()
	return nil
}

// Status returns the state of sync.
func (s Sync) Status(ctx context.Context) (SyncStatus, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return SyncStatus{}, err
	}
	return s.a.syncer.statusSnapshot(), nil
}

// Now syncs now.
func (s Sync) Now(ctx context.Context) (cloudsync.Report, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return cloudsync.Report{}, err
	}
	return s.a.syncer.run(ctx)
}

// Resolve resolves a conflict (local, remote or both) and syncs.
func (s Sync) Resolve(ctx context.Context, path, choice string) error {
	if err := s.a.syncer.enter(); err != nil {
		return err
	}
	defer s.a.syncer.account.RUnlock()
	s.a.syncer.mu.Lock()
	if s.a.syncer.running {
		s.a.syncer.mu.Unlock()
		return errors.New(tr(s.a, "syncBusy"))
	}
	next := cloneState(s.a.syncer.state)
	err := next.Resolve(path, choice)
	if err == nil {
		err = s.a.syncer.commitLocked(next)
	}
	s.a.syncer.mu.Unlock()
	if err != nil {
		return err
	}
	_, err = s.a.syncer.run(ctx)
	return err
}

// Disable turns sync off; forget also deletes the saved credentials and
// keys from this device. The server keeps its data.
func (s Sync) Disable(ctx context.Context, forget bool) error {
	sy := s.a.syncer
	if !sy.account.TryLock() {
		return errors.New(tr(s.a, "syncBusy"))
	}
	defer sy.account.Unlock()
	if err := sy.checkState(); err != nil {
		return err
	}
	if forget {
		return sy.replaceAccount(ctx, &cloudsync.State{DeviceID: sy.deviceID()}, "", "", "", func(st *config.Sync) { st.Enabled = false })
	}
	_, err := s.a.updateSettings(ctx, func(cs *config.Settings) { cs.Sync.Enabled = false })
	return err
}

// ChangePassphrase wraps the vault's key with a new passphrase.
func (s Sync) ChangePassphrase(ctx context.Context, passphrase string) error {
	if err := s.a.syncer.enter(); err != nil {
		return err
	}
	defer s.a.syncer.account.RUnlock()
	eng, err := s.a.syncer.engine()
	if err != nil {
		return err
	}
	defer eng.Client.CloseIdleConnections()
	return cloudsync.ChangePassphrase(ctx, eng.Client, eng.Dir, eng.Keys, passphrase)
}

// DeviceInfo is a device that syncs.
type DeviceInfo struct {
	ID string `json:"id"`
	// Name is the device's own name; Label the user's for it, if any.
	Name     string    `json:"name"`
	Label    string    `json:"label,omitempty"`
	OS       string    `json:"os"`
	Arch     string    `json:"arch,omitempty"`
	Version  string    `json:"version,omitempty"`
	LastSync time.Time `json:"lastSync"`
	Joined   time.Time `json:"joined,omitzero"`
	This     bool      `json:"this"`
	// Duplicate is set on an older entry of the same name and OS as
	// another, most likely the same computer before the app was installed
	// again.
	Duplicate bool `json:"duplicate,omitempty"`
	// HasKey reports that the device follows a replaced key by itself;
	// without, it needs the new passphrase.
	HasKey bool `json:"hasKey"`
	// Tailnet is set when the device takes word of changes over Tailscale.
	Tailnet bool `json:"tailnet,omitempty"`
}

// Devices lists the devices that sync with the vault, the latest first.
func (s Sync) Devices(ctx context.Context) ([]DeviceInfo, error) {
	if err := s.a.syncer.enter(); err != nil {
		return nil, err
	}
	defer s.a.syncer.account.RUnlock()
	eng, err := s.a.syncer.engine()
	if err != nil {
		return nil, err
	}
	defer eng.Client.CloseIdleConnections()
	devs, err := eng.Devices(ctx)
	if err != nil {
		return nil, err
	}
	return deviceInfoList(devs, s.a.syncer.deviceID()), nil
}

func deviceInfoList(devs map[string]cloudsync.Device, me string) []DeviceInfo {
	out := []DeviceInfo{}
	for id, d := range devs {
		out = append(out, DeviceInfo{
			ID: id, Name: d.Name, Label: d.Label, OS: d.OS, Arch: d.Arch, Version: d.Version, LastSync: d.LastSync, Joined: d.Joined,
			This: id == me, HasKey: len(d.PubKey) > 0, Tailnet: d.Tailnet != "",
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].This != out[j].This {
			return out[i].This
		}
		return out[i].LastSync.After(out[j].LastSync)
	})
	seen := map[string]bool{}
	for i := range out {
		k := strings.ToLower(out[i].Name) + "\x00" + out[i].OS
		if seen[k] && !out[i].This {
			out[i].Duplicate = true
		}
		seen[k] = true
	}
	return out
}

// RenameDevice names a device for every device of the vault; "" gives it
// back its own name.
func (s Sync) RenameDevice(ctx context.Context, id, label string) error {
	return s.a.syncer.withEngine(func(eng *cloudsync.Engine) error { return eng.RenameDevice(ctx, id, label) })
}

// RemoveDevices takes devices out of the vault, with their statistics.
// With revoke, the vault's key and passphrase are replaced too, so that
// they can no longer read what it holds; the devices that stay follow by
// themselves (or, for older versions, with the new passphrase).
func (s Sync) RemoveDevices(ctx context.Context, ids []string, revoke bool, passphrase string) error {
	if err := s.a.syncer.enter(); err != nil {
		return err
	}
	defer s.a.syncer.account.RUnlock()
	var paths []string
	for _, id := range ids {
		if id == s.a.syncer.deviceID() {
			return errors.New(tr(s.a, "syncRemoveSelf"))
		}
		paths = append(paths, usagePrefix+id)
	}
	err := s.a.syncer.withEngine(func(eng *cloudsync.Engine) error {
		if !revoke {
			return eng.RemoveDevice(ctx, ids, paths)
		}
		// Bring the vault up to date first: what the rotation encrypts
		// again is what the server has.
		if _, err := eng.Sync(ctx); err != nil {
			return err
		}
		_, err := eng.Rotate(ctx, passphrase, ids, paths)
		return err
	})
	if err != nil {
		return err
	}
	s.a.syncer.mu.Lock()
	s.a.syncer.queueLocked("remove-devices")
	s.a.syncer.mu.Unlock()
	return nil
}

// Rejoin follows a vault whose key another device replaced, with the new
// passphrase, and syncs.
func (s Sync) Rejoin(ctx context.Context, passphrase string) error {
	if err := s.a.syncer.enter(); err != nil {
		return err
	}
	defer s.a.syncer.account.RUnlock()
	err := s.a.syncer.withEngine(func(eng *cloudsync.Engine) error {
		keys, err := eng.Rejoin(ctx, passphrase)
		if err != nil {
			return err
		}
		return s.a.syncer.keepKeys(keys)
	})
	if err != nil {
		return err
	}
	s.a.syncer.mu.Lock()
	s.a.syncer.status.NeedPassphrase = false
	s.a.syncer.mu.Unlock()
	_, err = s.a.syncer.run(ctx)
	return err
}

// SyncActivity is something a device did to the vault.
type SyncActivity struct {
	At       time.Time          `json:"at"`
	DeviceID string             `json:"deviceId"`
	Device   string             `json:"device"`
	This     bool               `json:"this"`
	Kind     string             `json:"kind"`
	Changes  []cloudsync.Change `json:"changes"`
	Target   string             `json:"target,omitempty"`
	Detail   string             `json:"detail,omitempty"`
}

// Activity lists what the devices did to the vault, the latest first.
func (s Sync) Activity(ctx context.Context) ([]SyncActivity, error) {
	if err := s.a.syncer.enter(); err != nil {
		return nil, err
	}
	defer s.a.syncer.account.RUnlock()
	eng, err := s.a.syncer.engine()
	if err != nil {
		return nil, err
	}
	defer eng.Client.CloseIdleConnections()
	m, err := eng.Manifest(ctx)
	if err != nil {
		return nil, err
	}
	return syncActivityList(m, s.a.syncer.deviceID()), nil
}

func syncActivityList(m cloudsync.Manifest, me string) []SyncActivity {
	out := make([]SyncActivity, 0, len(m.Activity))
	for i := len(m.Activity) - 1; i >= 0; i-- {
		ac := m.Activity[i]
		it := SyncActivity{At: ac.At, DeviceID: ac.Device, Device: m.DeviceName(ac.Device), This: ac.Device == me, Kind: ac.Kind, Changes: ac.Changes, Detail: ac.Detail}
		if it.Changes == nil {
			it.Changes = []cloudsync.Change{}
		}
		if ac.Target != "" {
			it.Target = m.DeviceName(ac.Target)
		}
		out = append(out, it)
	}
	return out
}

// History lists what this device's syncs did, the latest first. A path
// with a name for people is "path\x00name".
func (s Sync) History(ctx context.Context) ([]cloudsync.Event, error) {
	s.a.syncer.mu.Lock()
	defer s.a.syncer.mu.Unlock()
	h := s.a.syncer.state.History
	out := make([]cloudsync.Event, 0, len(h))
	for i := len(h) - 1; i >= 0; i-- {
		out = append(out, h[i])
	}
	return out, nil
}

// Backups lists the backups of the device and, when sync is set up, of the
// server.
func (s Sync) Backups(ctx context.Context) ([]cloudsync.BackupInfo, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return nil, err
	}
	out := s.a.localBackups()
	if out == nil {
		out = []cloudsync.BackupInfo{}
	}
	if s.a.syncer.configured() {
		if err := s.a.syncer.enter(); err != nil {
			return out, err
		}
		defer s.a.syncer.account.RUnlock()
		if eng, err := s.a.syncer.engine(); err == nil {
			defer eng.Client.CloseIdleConnections()
			defer s.a.syncer.recordDAV("backup-list", eng)
			if remote, err := eng.ListBackups(ctx); err == nil {
				out = append(out, remote...)
			} else {
				return out, err
			}
		}
	}
	return out, nil
}

// CreateBackup makes a backup on the device, or on the server.
func (s Sync) CreateBackup(ctx context.Context, remote bool) (string, error) {
	if !remote {
		return s.a.createLocalBackup()
	}
	if err := s.a.syncer.enter(); err != nil {
		return "", err
	}
	defer s.a.syncer.account.RUnlock()
	eng, err := s.a.syncer.engine()
	if err != nil {
		return "", err
	}
	snap, err := s.a.remoteSnapshot()
	if err != nil {
		return "", err
	}
	defer eng.Client.CloseIdleConnections()
	defer s.a.syncer.recordDAV("backup-upload", eng)
	return eng.UploadBackup(ctx, snap, s.a.settings.Get().Backup.Keep)
}

func (s Sync) load(ctx context.Context, name string, remote bool) (cloudsync.Snapshot, error) {
	if !remote {
		return s.a.readLocalBackup(name)
	}
	if err := s.a.syncer.enter(); err != nil {
		return cloudsync.Snapshot{}, err
	}
	defer s.a.syncer.account.RUnlock()
	eng, err := s.a.syncer.engine()
	if err != nil {
		return cloudsync.Snapshot{}, err
	}
	defer eng.Client.CloseIdleConnections()
	defer s.a.syncer.recordDAV("backup-download", eng)
	snap, err := eng.DownloadBackup(ctx, name)
	delete(snap.Files, pathLocalRouting)
	return snap, err
}

// RestoreBackup replaces the app's data with a backup's. A backup of the
// current data is made first.
func (s Sync) RestoreBackup(ctx context.Context, name string, remote bool) error {
	if remote {
		if err := s.a.syncer.enter(); err != nil {
			return err
		}
		defer s.a.syncer.account.RUnlock()
	}
	snap, err := s.load(ctx, name, remote)
	if err != nil {
		return err
	}
	if _, err := s.a.createLocalBackup(); err != nil {
		return fmt.Errorf("back up the current data first: %w", err)
	}
	return s.a.restoreSnapshot(ctx, snap)
}

// DeleteBackup deletes a backup.
func (s Sync) DeleteBackup(ctx context.Context, name string, remote bool) error {
	if !remote {
		if strings.ContainsAny(name, `/\`) {
			return errors.New("invalid backup name")
		}
		return os.Remove(filepath.Join(s.a.dirs.Backups, name))
	}
	if err := s.a.syncer.enter(); err != nil {
		return err
	}
	defer s.a.syncer.account.RUnlock()
	eng, err := s.a.syncer.engine()
	if err != nil {
		return err
	}
	defer eng.Client.CloseIdleConnections()
	defer s.a.syncer.recordDAV("backup-delete", eng)
	return eng.DeleteBackup(ctx, name)
}

// ExportBackup saves a backup to a file the user picks, encrypted with a
// password of their choice.
func (s Sync) ExportBackup(ctx context.Context, name string, remote bool, password string) (string, error) {
	var snap cloudsync.Snapshot
	var err error
	if name == "" {
		snap, err = s.a.snapshotAll()
	} else {
		snap, err = s.load(ctx, name, remote)
	}
	if err != nil {
		return "", err
	}
	data, err := cloudsync.Export(snap, password)
	if err != nil {
		return "", err
	}
	path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{Parent: mygo.CallerWindow(ctx), DefaultPath: "MyGO-Clash-" + snap.Created.Local().Format("20060102-150405") + ".mgcbak"})
	if err != nil || path == "" {
		return "", err
	}
	return path, secure.WriteFileAtomic(path, data, 0o600)
}

// ImportBackup restores a file made by ExportBackup.
func (s Sync) ImportBackup(ctx context.Context, password string) error {
	paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{Parent: mygo.CallerWindow(ctx), Filters: []mygo.FileFilter{{Name: "MyGO-Clash backup", Extensions: []string{"mgcbak"}}}})
	if err != nil || len(paths) == 0 {
		return err
	}
	data, err := os.ReadFile(paths[0])
	if err != nil {
		return err
	}
	snap, err := cloudsync.Import(data, password)
	if err != nil {
		return err
	}
	if _, err := s.a.createLocalBackup(); err != nil {
		return err
	}
	return s.a.restoreSnapshot(ctx, snap)
}

func cloneState(st *cloudsync.State) *cloudsync.State {
	data, _ := json.Marshal(st)
	var out cloudsync.State
	_ = json.Unmarshal(data, &out)
	return &out
}
