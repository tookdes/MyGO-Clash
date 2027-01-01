package profiles

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// ErrNotFound is returned for items that do not exist.
var ErrNotFound = errors.New("no such profile")

// Index is the list of items and the current profile.
type Index struct {
	Current string    `json:"current"`
	Items   []Profile `json:"items"`
}

// diskIndex keeps retries out of Profile and exported bundles.
type diskIndex struct {
	Index
	Retries map[string]retryState `json:"retries,omitempty"`
}

type retryState struct {
	FailedAt time.Time `json:"failedAt"`
	Step     int       `json:"step"`
}

// Manager keeps the profiles in a directory, sealed.
type Manager struct {
	dir    string
	sealer *secure.Sealer

	mu    sync.Mutex
	index diskIndex

	// ProxyAddr returns the address of the core's mixed proxy, for
	// downloads through it ("" when the core is not running).
	ProxyAddr func() string
	// OnChange is called after the profiles changed; content reports a
	// change of what an item holds, which matters to the runtime when the
	// item belongs to the current profile.
	OnChange func(uid string, content bool)
	// OnSyncChange runs synchronously outside mu for local item or order
	// changes. Current profile and selector choices are device-local.
	OnSyncChange func()

	updating sync.Map // uid → struct{}: updates in flight
}

const indexLabel = "profiles/index"

func contentLabel(uid string) string { return "profiles/item/" + uid }

type globalExtension struct{ uid, kind, name string }

var globalExtensions = []globalExtension{
	{GlobalMerge, TypeMerge, "Global Merge"},
	{GlobalScript, TypeScript, "Global Script"},
	{GlobalRules, TypeRules, "Global Rules"},
}

var globalByKey = func() map[string]globalExtension {
	byKey := make(map[string]globalExtension, len(globalExtensions))
	for _, g := range globalExtensions {
		byKey[uidKey(g.uid)] = g
	}
	return byKey
}()

// Open loads the profiles of dir.
func Open(dir string, sealer *secure.Sealer) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	m := &Manager{dir: dir, sealer: sealer}
	data, err := sealer.ReadFile(m.indexPath(), indexLabel)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("read the profiles: %w", err)
	default:
		if err := json.Unmarshal(data, &m.index); err != nil {
			return nil, fmt.Errorf("read the profiles: %w", err)
		}
	}
	// Never bootstrap a global over a differently spelled legacy item.
	if err := validateUIDs(nil, m.index.Items); err != nil {
		return nil, fmt.Errorf("read the profiles: %w", err)
	}
	changed := false
	for _, g := range globalExtensions {
		if m.find(g.uid) < 0 {
			m.index.Items = append(m.index.Items, Profile{UID: g.uid, Type: g.kind, Name: g.name, Updated: time.Now().Unix()})
			if err := m.writeContent(g.uid, []byte(template(g.kind))); err != nil {
				return nil, err
			}
			changed = true
		}
	}
	if changed {
		if err := m.saveIndex(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *Manager) indexPath() string             { return filepath.Join(m.dir, "index.bin") }
func (m *Manager) contentPath(uid string) string { return filepath.Join(m.dir, uid+".bin") }

func (m *Manager) find(uid string) int {
	return slices.IndexFunc(m.index.Items, func(p Profile) bool { return p.UID == uid })
}

func (m *Manager) saveIndex() error {
	data, err := json.Marshal(m.index)
	if err != nil {
		return err
	}
	return m.sealer.WriteFile(m.indexPath(), data, indexLabel)
}

func (m *Manager) writeContent(uid string, data []byte) error {
	return m.sealer.WriteFile(m.contentPath(uid), data, contentLabel(uid))
}

func (m *Manager) prevPath(uid string) string { return filepath.Join(m.dir, uid+".prev.bin") }

func prevLabel(uid string) string { return "profiles/prev/" + uid }

// Rollback puts back the content a profile had before its last update, and
// keeps the one it replaces as the previous, so that a second rollback
// undoes the first.
func (m *Manager) Rollback(uid string) (Profile, error) {
	m.mu.Lock()
	p, changed, err := m.rollbackLocked(uid)
	m.mu.Unlock()
	if err == nil {
		m.changed(uid, true)
		m.syncChanged(nil, changed)
	}
	return p, err
}

func (m *Manager) rollbackLocked(uid string) (Profile, bool, error) {
	i := m.find(uid)
	if i < 0 {
		return Profile{}, false, ErrNotFound
	}
	p := m.index.Items[i]
	if p.Prev == nil {
		return Profile{}, false, errors.New("the profile has no previous version")
	}
	prev, err := m.sealer.ReadFile(m.prevPath(uid), prevLabel(uid))
	if err != nil {
		return Profile{}, false, fmt.Errorf("read the previous version: %w", err)
	}
	cur, err := m.readContent(uid)
	if err != nil {
		return Profile{}, false, err
	}
	next := m.draft()
	it := &next.Items[i]
	old := Version{Updated: it.Updated, Size: it.Size, Proxies: it.Proxies, Groups: it.Groups}
	it.Updated, it.Size, it.Proxies, it.Groups = it.Prev.Updated, it.Prev.Size, it.Prev.Proxies, it.Prev.Groups
	it.Prev = &old
	it.LastError = ""
	delete(next.Retries, uid)
	err = m.commitLocked(next, itemWrite{uid: uid, data: cur, prev: true}, itemWrite{uid: uid, data: prev})
	return *it, !bytes.Equal(cur, prev), err
}

func (m *Manager) syncChanged(err error, changed bool) {
	if err == nil && changed && m.OnSyncChange != nil {
		m.OnSyncChange()
	}
}

func (m *Manager) changed(uid string, content bool) {
	if m.OnChange != nil {
		go m.OnChange(uid, content)
	}
}

// List returns the index.
func (m *Manager) List() Index {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Index{Current: m.index.Current, Items: slices.Clone(m.index.Items)}
}

// Get returns an item.
func (m *Manager) Get(uid string) (Profile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.find(uid)
	if i < 0 {
		return Profile{}, ErrNotFound
	}
	return m.index.Items[i], nil
}

// Current returns the current profile, if any.
func (m *Manager) Current() (Profile, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.find(m.index.Current)
	if i < 0 {
		return Profile{}, false
	}
	return m.index.Items[i], true
}

// SameURL returns the remote profiles whose subscription is url, without
// except, as copies.
func (m *Manager) SameURL(url, except string) []Profile {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Profile
	for _, p := range m.index.Items {
		if p.UID != except && p.Type == TypeRemote && p.URL == url {
			out = append(out, p)
		}
	}
	return out
}

// SameURLWinner picks the profile that survives when two share a URL:
// the one updated most recently, then the smaller UID, so that devices
// syncing with each other all pick the same one.
func SameURLWinner(a, b Profile) Profile {
	switch {
	case a.Updated != b.Updated:
		if a.Updated > b.Updated {
			return a
		}
		return b
	case a.UID < b.UID:
		return a
	default:
		return b
	}
}

// Content returns what an item holds.
func (m *Manager) Content(uid string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.find(uid) < 0 {
		return nil, ErrNotFound
	}
	return m.readContent(uid)
}

func (m *Manager) readContent(uid string) ([]byte, error) {
	data, err := m.sealer.ReadFile(m.contentPath(uid), contentLabel(uid))
	if errors.Is(err, secure.ErrNotSealed) {
		return data, nil
	}
	return data, err
}

// NewProfile describes a profile to create.
type NewProfile struct {
	Type    string `json:"type"` // remote or local
	Name    string `json:"name"`
	Desc    string `json:"desc"`
	URL     string `json:"url"`
	Content string `json:"content"` // a local profile's YAML; "" for the template
	Option  Option `json:"option"`
}

func (m *Manager) subscriptionLocked(url string) (winner Profile) {
	for _, p := range m.index.Items {
		if p.Type == TypeRemote && p.URL == url {
			if winner.UID == "" {
				winner = p
			} else {
				winner = SameURLWinner(winner, p)
			}
		}
	}
	return winner
}

// Create creates a profile: it downloads a remote one first. A remote
// profile whose URL the app already has is reused: the same subscription
// added twice, here or on another device that syncs with this one, would
// only make duplicates.
func (m *Manager) Create(ctx context.Context, np NewProfile) (Profile, error) {
	if np.Type == TypeRemote {
		if url := strings.TrimSpace(np.URL); url != "" {
			m.mu.Lock()
			winner := m.subscriptionLocked(url)
			m.mu.Unlock()
			if winner.UID != "" {
				return winner, nil
			}
		}
	}
	p := Profile{UID: newUID(np.Type), Type: np.Type, Name: strings.TrimSpace(np.Name), Desc: np.Desc, Option: np.Option}
	var content []byte
	switch np.Type {
	case TypeRemote:
		f, err := Fetch(ctx, np.URL, m.fetchOptions(np.Option))
		if err != nil && !np.Option.WithProxy && m.proxyAddr() != "" {
			// Subscriptions are often blocked where the proxy is needed.
			opt := np.Option
			opt.WithProxy = true
			if f2, err2 := Fetch(ctx, np.URL, m.fetchOptions(opt)); err2 == nil {
				f, err = f2, nil
			}
		}
		if err != nil {
			return Profile{}, err
		}
		p.URL = strings.TrimSpace(np.URL)
		applyFetched(&p, f)
		if p.Name == "" {
			p.Name = f.Name
		}
		content = f.Content
	case TypeLocal:
		content = []byte(np.Content)
		if strings.TrimSpace(np.Content) == "" {
			content = []byte(template(TypeLocal))
		} else {
			normalized, converted, err := Normalize(content)
			if err != nil {
				return Profile{}, err
			}
			content, p.Converted = normalized, converted
			if converted {
				p.Skipped = len(SkippedLinks([]byte(np.Content)))
			}
		}
		if p.Name == "" {
			p.Name = "Local profile"
		}
		p.Updated = time.Now().Unix()
		p.Size = len(content)
		if cfg, err := yamlx.Parse(content); err == nil {
			p.Proxies, p.Groups = countOf(cfg)
		}
	default:
		return Profile{}, fmt.Errorf("cannot create a profile of type %q", np.Type)
	}
	m.mu.Lock()
	// Another create may have finished while the subscription downloaded.
	if p.Type == TypeRemote {
		if winner := m.subscriptionLocked(p.URL); winner.UID != "" {
			m.mu.Unlock()
			return winner, nil
		}
	}
	next := m.draft()
	next.Items = append(next.Items, p)
	first := next.Current == ""
	if first {
		next.Current = p.UID
	}
	err := m.commitLocked(next, itemWrite{uid: p.UID, data: content})
	m.mu.Unlock()
	if err != nil {
		return Profile{}, err
	}
	m.changed(p.UID, first)
	m.syncChanged(nil, true)
	return p, nil
}

func applyFetched(p *Profile, f *Fetched) {
	p.Updated = time.Now().Unix()
	p.Usage = f.Usage
	if f.Home != "" {
		p.Home = f.Home
	}
	p.Size = len(f.Content)
	p.Proxies, p.Groups = f.Proxies, f.Groups
	p.Converted = f.Converted
	p.Skipped = f.Skipped
	p.Suggested = f.UpdateInterval
	p.LastError = ""
}

func (m *Manager) proxyAddr() string {
	if m.ProxyAddr == nil {
		return ""
	}
	return m.ProxyAddr()
}

func (m *Manager) fetchOptions(o Option) FetchOptions {
	fo := FetchOptions{UserAgent: o.UserAgent, Insecure: o.Insecure, Timeout: time.Duration(o.TimeoutSeconds) * time.Second}
	if o.WithProxy {
		if addr := m.proxyAddr(); addr != "" {
			fo.Proxy = "http://" + addr
		}
	}
	return fo
}

// Update downloads a remote profile again. withProxy forces the download
// through the core's proxy (true), directly (false), or as the profile
// says (nil).
func (m *Manager) Update(ctx context.Context, uid string, withProxy *bool) (Profile, error) {
	if _, busy := m.updating.LoadOrStore(uid, struct{}{}); busy {
		return Profile{}, errors.New("the profile is updating already")
	}
	defer m.updating.Delete(uid)
	p, err := m.Get(uid)
	if err != nil {
		return Profile{}, err
	}
	if p.Type != TypeRemote {
		return Profile{}, errors.New("only remote profiles update")
	}
	opt := p.Option
	if withProxy != nil {
		opt.WithProxy = *withProxy
	}
	f, err := Fetch(ctx, p.URL, m.fetchOptions(opt))
	if err != nil && withProxy == nil && !opt.WithProxy && m.proxyAddr() != "" {
		opt.WithProxy = true
		if f2, err2 := Fetch(ctx, p.URL, m.fetchOptions(opt)); err2 == nil {
			f, err = f2, nil
		}
	}
	if err != nil {
		m.updateFailed(uid, p.URL, err)
		return Profile{}, err
	}
	// All fields populated by applyFetched are refresh metadata. Only a
	// changed normalized body warrants a sync, independently of rollback.
	m.mu.Lock()
	i := m.find(uid)
	if i < 0 || m.index.Items[i].Type != TypeRemote || m.index.Items[i].URL != p.URL {
		m.mu.Unlock()
		return Profile{}, ErrNotFound
	}
	next := m.draft()
	it := &next.Items[i]
	old, readErr := m.readContent(uid)
	bodyChanged := readErr != nil || !bytes.Equal(old, f.Content)
	var writes []itemWrite
	if readErr == nil && len(old) > 0 && bodyChanged {
		writes = append(writes, itemWrite{uid: uid, data: old, prev: true})
		it.Prev = &Version{Updated: it.Updated, Size: it.Size, Proxies: it.Proxies, Groups: it.Groups}
	}
	writes = append(writes, itemWrite{uid: uid, data: f.Content})
	applyFetched(it, f)
	delete(next.Retries, uid)
	p = *it
	err = m.commitLocked(next, writes...)
	m.mu.Unlock()
	if err != nil {
		m.updateFailed(uid, p.URL, err)
		return Profile{}, err
	}
	m.changed(uid, true)
	m.syncChanged(nil, bodyChanged)
	return p, err
}

var retryMinutes = [...]int{5, 10, 20, 30}

func (m *Manager) updateFailed(uid, url string, err error) {
	failedAt := time.Now()
	m.mu.Lock()
	i := m.find(uid)
	if i < 0 || m.index.Items[i].Type != TypeRemote || m.index.Items[i].URL != url {
		m.mu.Unlock()
		return
	}
	next := m.draft()
	next.Items[i].LastError = err.Error()
	if next.Retries == nil {
		next.Retries = make(map[string]retryState)
	}
	step := min(next.Retries[uid].Step+1, len(retryMinutes))
	next.Retries[uid] = retryState{FailedAt: failedAt, Step: step}
	saved := m.commitLocked(next) == nil
	m.mu.Unlock()
	if saved {
		m.changed(uid, false)
	}
}

func (m *Manager) nextUpdateLocked(p Profile) time.Time {
	if p.Type != TypeRemote || p.Interval() <= 0 {
		return time.Time{}
	}
	if r := m.index.Retries[p.UID]; r.Step > 0 {
		minutes := retryMinutes[min(r.Step, len(retryMinutes))-1]
		return r.FailedAt.Add(time.Duration(minutes) * time.Minute)
	}
	return time.Unix(p.Updated, 0).Add(time.Duration(p.Interval()) * time.Minute)
}

// Due returns the remote profiles whose scheduled update is due.
func (m *Manager) Due(now time.Time) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var due []string
	for _, p := range m.index.Items {
		if next := m.nextUpdateLocked(p); !next.IsZero() && !now.Before(next) {
			due = append(due, p.UID)
		}
	}
	return due
}

// NextUpdate returns when a profile updates next, or zero.
func (m *Manager) NextUpdate(uid string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if i := m.find(uid); i >= 0 {
		return m.nextUpdateLocked(m.index.Items[i])
	}
	return time.Time{}
}

// DefaultUpdateConcurrency bounds parallel remote profile downloads because
// each Fetch allocates its own http.Transport and may buffer up to 32 MiB.
const DefaultUpdateConcurrency = 4

// UpdateBatch updates uids concurrently, running at most limit downloads at a
// time (DefaultUpdateConcurrency when limit <= 0). When perItemTimeout > 0,
// each update runs under a child context with that timeout. If report is
// non-nil, calls to it are serialized within this batch, once per attempted UID.
// The result is the number of entries dispatched from the front of uids.
// When ctx is canceled, no new updates are started and in-flight downloads
// receive cancellation.
func (m *Manager) UpdateBatch(ctx context.Context, uids []string, limit int, perItemTimeout time.Duration, report func(uid string, err error)) int {
	if len(uids) == 0 {
		return 0
	}
	if limit <= 0 {
		limit = DefaultUpdateConcurrency
	}
	sem := make(chan struct{}, min(limit, len(uids)))
	started := 0
	var wg sync.WaitGroup
	var reportMu sync.Mutex

loop:
	for _, uid := range uids {
		if ctx.Err() != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		if ctx.Err() != nil {
			<-sem
			break
		}
		started++
		wg.Add(1)
		go func(uid string) {
			defer wg.Done()
			defer func() { <-sem }()
			uctx := ctx
			var cancel context.CancelFunc
			if perItemTimeout > 0 {
				uctx, cancel = context.WithTimeout(ctx, perItemTimeout)
				defer cancel()
			}
			_, err := m.Update(uctx, uid, nil)
			if report != nil {
				reportMu.Lock()
				report(uid, err)
				reportMu.Unlock()
			}
		}(uid)
	}
	wg.Wait()
	return started
}

// RunScheduler updates due profiles every minute until ctx ends. report
// is told about each update.
func (m *Manager) RunScheduler(ctx context.Context, report func(uid string, err error)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		m.UpdateBatch(ctx, m.Due(time.Now()), 0, 2*time.Minute, report)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Patch describes changes to an item.
type Patch struct {
	Name   *string `json:"name,omitempty"`
	Desc   *string `json:"desc,omitempty"`
	URL    *string `json:"url,omitempty"`
	Option *Option `json:"option,omitempty"`
}

// Patch changes an item's properties.
func (m *Manager) Patch(uid string, p Patch) (Profile, error) {
	m.mu.Lock()
	i := m.find(uid)
	if i < 0 {
		m.mu.Unlock()
		return Profile{}, ErrNotFound
	}
	next := m.draft()
	it := &next.Items[i]
	before := *it
	if p.Name != nil {
		it.Name = strings.TrimSpace(*p.Name)
	}
	if p.Desc != nil {
		it.Desc = *p.Desc
	}
	if p.URL != nil && it.Type == TypeRemote {
		it.URL = strings.TrimSpace(*p.URL)
		if it.URL != before.URL {
			delete(next.Retries, uid)
			it.LastError = ""
		}
	}
	if p.Option != nil {
		o := *p.Option
		// The extensions are the app's to link, not the patch's.
		for _, k := range ExtensionKinds {
			o.setExtension(k, it.Option.Extension(k))
		}
		it.Option = o
	}
	out := *it
	err := m.commitLocked(next)
	m.mu.Unlock()
	if err != nil {
		return Profile{}, err
	}
	m.changed(uid, false)
	m.syncChanged(err, !before.SameSyncProperties(out))
	return out, err
}

// SetContent replaces what an item holds, after checking it.
func (m *Manager) SetContent(uid string, content []byte) error {
	p, err := m.Get(uid)
	if err != nil {
		return err
	}
	if err := Check(p.Type, content); err != nil {
		return err
	}
	m.mu.Lock()
	i := m.find(uid)
	if i < 0 || m.index.Items[i].Type != p.Type {
		m.mu.Unlock()
		return ErrNotFound
	}
	old, readErr := m.readContent(uid)
	next := m.draft()
	it := &next.Items[i]
	it.Updated = time.Now().Unix()
	it.Size = len(content)
	if it.IsProfile() {
		if cfg, err := yamlx.Parse(content); err == nil {
			it.Proxies, it.Groups = countOf(cfg)
		}
	}
	err = m.commitLocked(next, itemWrite{uid: uid, data: content})
	m.mu.Unlock()
	if err != nil {
		return err
	}
	m.changed(uid, true)
	m.syncChanged(err, readErr != nil || !bytes.Equal(old, content))
	return err
}

// Check checks the content of an item of a type: valid YAML of the right
// shape, or a script that compiles.
func Check(kind string, content []byte) error {
	switch kind {
	case TypeScript:
		return enhance.CheckScript(string(content))
	case TypeRules, TypeProxies, TypeGroups:
		_, err := enhance.ParseSeq(content)
		return err
	default:
		_, err := yamlx.Parse(content)
		return err
	}
}

// Extension returns the UID of a profile's extension of a kind, creating
// it from its template the first time.
func (m *Manager) Extension(uid, kind string) (string, error) {
	if !slices.Contains(ExtensionKinds, kind) {
		return "", fmt.Errorf("unknown extension %q", kind)
	}
	if uid == GlobalRules && kind == TypeRules {
		return uid, nil // the global quick rules are their own extension
	}
	m.mu.Lock()
	ext, created, err := m.extensionLocked(uid, kind)
	m.mu.Unlock()
	m.syncChanged(err, created)
	return ext, err
}

func (m *Manager) extensionLocked(uid, kind string) (string, bool, error) {
	i := m.find(uid)
	if i < 0 {
		return "", false, ErrNotFound
	}
	if ext := m.index.Items[i].Option.Extension(kind); ext != "" {
		if j := m.find(ext); j >= 0 && m.index.Items[j].Type == kind && !globalItem(ext) {
			return ext, false, nil
		}
	}
	ext := Profile{UID: newUID(kind), Type: kind, Name: m.index.Items[i].Name + " · " + kind, Updated: time.Now().Unix()}
	content := []byte(template(kind))
	ext.Size = len(content)
	next := m.draft()
	next.Items = append(next.Items, ext)
	next.Items[i].Option.setExtension(kind, ext.UID)
	if err := m.commitLocked(next, itemWrite{uid: ext.UID, data: content}); err != nil {
		return "", false, err
	}
	return ext.UID, true, nil
}

// Delete deletes an item and its extensions. Deleting the current profile
// makes the next one current.
func (m *Manager) Delete(uid string) error {
	return m.deleteItem(uid, true)
}

// DeleteFromSync applies a remote deletion without scheduling another sync.
func (m *Manager) DeleteFromSync(uid string) error {
	return m.deleteItem(uid, false)
}

func globalItem(uid string) bool {
	_, reserved := globalByKey[uidKey(uid)]
	return reserved
}

func (m *Manager) deleteItem(uid string, local bool) error {
	return m.removeItem(uid, local, true)
}

// Sync tombstones address one document at a time, unlike profile deletion.
func (m *Manager) removeItem(uid string, local, cascade bool) error {
	if globalItem(uid) {
		return errors.New("the global extensions cannot be deleted")
	}
	m.mu.Lock()
	i := m.find(uid)
	if i < 0 {
		m.mu.Unlock()
		if !cascade {
			return nil // replayed tombstone
		}
		return ErrNotFound
	}
	next := m.draft()
	gone := []string{uid}
	if cascade {
		for _, kind := range ExtensionKinds {
			ext := next.Items[i].Option.Extension(kind)
			if ext == "" || globalItem(ext) {
				continue
			}
			if j := m.find(ext); j >= 0 && next.Items[j].Type == kind && !referencedByOther(next.Items, uid, ext) {
				gone = append(gone, ext)
			}
		}
	}
	next.Items = slices.DeleteFunc(next.Items, func(p Profile) bool { return slices.Contains(gone, p.UID) })
	for _, g := range gone {
		delete(next.Retries, g)
	}
	affectsCurrent := next.Current == uid
	for j := range next.Items {
		for _, kind := range ExtensionKinds {
			if next.Items[j].Option.Extension(kind) == uid {
				affectsCurrent = affectsCurrent || next.Items[j].UID == next.Current
				next.Items[j].Option.setExtension(kind, "")
			}
		}
	}
	if next.Current == uid {
		next.Current = ""
		if cascade {
			for _, p := range next.Items {
				if p.IsProfile() {
					next.Current = p.UID
					break
				}
			}
		}
	}
	if err := m.commitLocked(next); err != nil {
		m.mu.Unlock()
		return err
	}
	for _, g := range gone {
		m.removeFilesLocked(g)
	}
	m.mu.Unlock()
	if affectsCurrent {
		m.changed("", true) // the deleted UID no longer resolves in the runtime
	} else {
		m.changed(uid, !cascade)
	}
	m.syncChanged(nil, local)
	return nil
}

func referencedByOther(items []Profile, owner, ext string) bool {
	for _, p := range items {
		if p.UID != owner {
			for _, kind := range ExtensionKinds {
				if p.Option.Extension(kind) == ext {
					return true
				}
			}
		}
	}
	return false
}

// Reorder puts the profiles in the order of uids; others keep theirs, after.
func (m *Manager) Reorder(uids []string) error {
	return m.reorder(uids, true)
}

// ReorderFromSync applies remote ordering without scheduling another sync.
func (m *Manager) ReorderFromSync(uids []string) error {
	return m.reorder(uids, false)
}

func (m *Manager) reorder(uids []string, local bool) error {
	m.mu.Lock()
	pos := map[string]int{}
	for i, u := range uids {
		pos[u] = i
	}
	compare := func(a, b Profile) int {
		ia, oka := pos[a.UID]
		ib, okb := pos[b.UID]
		switch {
		case oka && okb:
			return ia - ib
		case oka:
			return -1
		case okb:
			return 1
		}
		return 0
	}
	changed := !slices.IsSortedFunc(m.index.Items, compare)
	next := m.draft()
	if changed {
		slices.SortStableFunc(next.Items, compare)
	}
	err := m.commitLocked(next)
	m.mu.Unlock()
	if err == nil {
		m.changed("", false)
	}
	m.syncChanged(err, local && changed)
	return err
}

// SetCurrent makes a profile current.
func (m *Manager) SetCurrent(uid string) error {
	return m.setCurrent(uid, true)
}

// SetCurrentForApply is for a caller that will apply synchronously. Still
// refresh observers, but do not enqueue another asynchronous apply.
func (m *Manager) SetCurrentForApply(uid string) error {
	return m.setCurrent(uid, false)
}

func (m *Manager) setCurrent(uid string, schedule bool) error {
	m.mu.Lock()
	i := m.find(uid)
	if i < 0 || !m.index.Items[i].IsProfile() {
		m.mu.Unlock()
		return ErrNotFound
	}
	prev := m.index.Current
	m.index.Current = uid
	err := m.saveIndex()
	if err != nil {
		m.index.Current = prev
	}
	m.mu.Unlock()
	if err == nil {
		m.changed(uid, schedule)
	}
	return err
}

// RecordSelection remembers the selection of a group in the current
// profile.
func (m *Manager) RecordSelection(group, now string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.find(m.index.Current)
	if i < 0 {
		return
	}
	sel := slices.Clone(m.index.Items[i].Selected)
	if j := slices.IndexFunc(sel, func(s Selected) bool { return s.Name == group }); j >= 0 {
		if sel[j].Now == now {
			return
		}
		sel[j].Now = now
	} else {
		sel = append(sel, Selected{Name: group, Now: now})
	}
	next := m.draft()
	next.Items[i].Selected = sel
	_ = m.commitLocked(next)
}

// Bundle is every item with its content, for backups and sync.
type Bundle struct {
	Index    Index             `json:"index"`
	Contents map[string][]byte `json:"contents"`
}

// Export returns every item with its content.
func (m *Manager) Export() (Bundle, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := Index{Current: m.index.Current, Items: slices.Clone(m.index.Items)}
	b := Bundle{Index: idx, Contents: map[string][]byte{}}
	for _, p := range idx.Items {
		data, err := m.readContent(p.UID)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return Bundle{}, fmt.Errorf("%s: %w", p.Name, err)
		}
		b.Contents[p.UID] = data
	}
	return b, nil
}

// SameSyncProperties compares editable properties, not download metadata or
// device-specific state. Callers compare the document body separately.
func (p Profile) SameSyncProperties(q Profile) bool {
	return p.UID == q.UID && p.Type == q.Type && p.Name == q.Name && p.Desc == q.Desc && p.URL == q.URL && p.Option == q.Option
}

// sameSyncItemsLocked compares item order, editable properties and bodies, not
// device selections, rollback history or fields derived from downloads.
func (m *Manager) sameSyncItemsLocked(b Bundle) bool {
	items := m.index.Items
	if len(items) != len(b.Index.Items) {
		return false
	}
	for i, p := range items {
		if !p.SameSyncProperties(b.Index.Items[i]) {
			return false
		}
		if body, ok := b.Contents[p.UID]; ok {
			if old, err := m.readContent(p.UID); err != nil || !bytes.Equal(old, body) {
				return false
			}
		}
	}
	return true
}

// Import replaces every item with those of a bundle.
func (m *Manager) Import(b Bundle) error {
	keep := make(map[string]bool, len(b.Index.Items))
	for _, p := range b.Index.Items {
		if !validUID(p.UID) || keep[p.UID] {
			return fmt.Errorf("invalid item %q", p.UID)
		}
		keep[p.UID] = true
	}
	writes := make([]itemWrite, 0, len(b.Contents))
	for uid, data := range b.Contents {
		if !keep[uid] {
			return fmt.Errorf("invalid item %q", uid)
		}
		writes = append(writes, itemWrite{uid: uid, data: data})
	}
	m.mu.Lock()
	old := m.index.Items
	// Older bundles may predate one or more global extensions.
	b.Index.Items = slices.Clone(b.Index.Items)
	for _, p := range old {
		if globalItem(p.UID) && !keep[p.UID] {
			b.Index.Items = append(b.Index.Items, p)
			keep[p.UID] = true
		}
	}
	changed := m.OnSyncChange != nil && !m.sameSyncItemsLocked(b)
	next := diskIndex{Index: b.Index}
	if err := m.commitLocked(next, writes...); err != nil {
		m.mu.Unlock()
		return err
	}
	for _, p := range old {
		if !keep[p.UID] {
			m.removeFilesLocked(p.UID)
		}
	}
	m.mu.Unlock()
	m.changed(b.Index.Current, true)
	m.syncChanged(nil, changed)
	return nil
}

// UpsertItem adds or replaces one item with its content, as sync does.
// A nil profile deletes just this item; tombstones may be replayed.
func (m *Manager) UpsertItem(p *Profile, uid string, content []byte) error {
	if !validUID(uid) || (p != nil && p.UID != uid) {
		return fmt.Errorf("invalid item %q", uid)
	}
	if p == nil {
		return m.removeItem(uid, false, false)
	}
	m.mu.Lock()
	next := m.draft()
	if i := m.find(uid); i >= 0 {
		if next.Items[i].URL != p.URL || p.Type != TypeRemote {
			delete(next.Retries, uid)
		}
		next.Items[i] = *p
	} else {
		next.Items = append(next.Items, *p)
	}
	err := m.commitLocked(next, itemWrite{uid: uid, data: content})
	m.mu.Unlock()
	if err == nil {
		m.changed(uid, true)
	}
	return err
}

// SetCurrentQuiet sets the current profile without checks, as sync does.
func (m *Manager) SetCurrentQuiet(uid string) error {
	m.mu.Lock()
	next := m.index
	next.Current = uid
	err := m.commitLocked(next)
	m.mu.Unlock()
	if err == nil {
		m.changed(uid, true)
	}
	return err
}
