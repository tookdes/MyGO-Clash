package profiles

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

var ErrInvalidYAML = errors.New("invalid profile YAML")

// Inputs are what the runtime configuration depends on besides profiles.
type Inputs struct {
	Base enhance.Base
	// Builtin makes old profiles work with mihomo.
	Builtin bool
	// DNS is the DNS override to apply, or nil.
	DNS *yamlx.Map
	// Tailnet routes a tailnet, or nil.
	Tailnet  *enhance.Tailnet
	EasyTier *enhance.EasyTier
}

// Runtime is a generated configuration.
type Runtime struct {
	ProfileUID  string
	ProfileName string
	ContentHash [32]byte `json:"-"` // same UID can receive new proxy groups on refresh
	Generation  uint64   `json:"-"` // not persisted, not derived from content
	pending     *pendingUpdate
	// Bare has no selected profile or standalone mesh routing. Its mixed
	// listener is useful for administration but is not a proxy exit.
	Bare bool
	// Chain metadata is not exported into the YAML or copied into settings.
	SubscriptionFronts map[string]string
	Chains             enhance.ChainPlan
	// Display is the configuration as the user sees and exports it.
	Display *yamlx.Map
	// Core is what the core runs: the same, with the tailnet's outbound as
	// a placeholder the core swaps for its node.
	Core *yamlx.Map
	// Logs are the notes and console output of each extension, by UID.
	Logs map[string][]enhance.LogEntry
	// OwnDNS reports that the profile configures DNS itself.
	OwnDNS bool
}

type rollbackKey struct{}

// RollbackContext binds a failure to the exact update, even across A-B-A
// replacements. A runtime generated before an update captures nil.
func (rt *Runtime) RollbackContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, rollbackKey{}, rt.pending)
}

// ConfirmApplied retires just the generation accepted by the core.
func (m *Manager) ConfirmApplied(rt *Runtime) error {
	m.mu.Lock()
	uid := rt.ProfileUID
	hash, held := m.index.Unconfirmed[uid]
	if !held || m.index.Current != uid || rt.ContentHash != hash || m.pending == nil || m.pending != rt.pending {
		m.mu.Unlock()
		return nil
	}
	refresh := m.index.Refreshed[uid]
	delete(m.index.Refreshed, uid)
	delete(m.index.Unconfirmed, uid)
	err := m.saveIndex()
	// A successful apply revokes rollback even if saving the release
	// fails. Keep the identity on failure so a stale receipt cannot retry it.
	m.pending.at = time.Time{}
	m.pending.fallback = nil
	if err != nil {
		m.index.Unconfirmed[uid] = hash
		if refresh {
			m.index.Refreshed[uid] = true
		}
	} else {
		m.pending = nil
	}
	m.mu.Unlock()
	// An earlier sync may have skipped this item while Apply was in flight.
	m.syncChanged(err, true)
	return err
}

// A standalone mesh routes only its own prefixes through the mesh. With
// neither a profile nor a mesh, don't silently turn a deleted subscription
// into a catch-all DIRECT policy. Explicit Direct mode remains available.
const emptyProfile = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,REJECT\n"
const meshProfile = "proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n"

// Read the profile and its referenced extensions from one index generation.
// Never hold the store lock while parsing or executing a script.
func (m *Manager) runtimeSnapshot() (Profile, map[string][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.runtimeSnapshotLocked()
}

func (m *Manager) runtimeSnapshotLocked() (Profile, map[string][]byte, error) {
	var cur Profile
	lock, err := m.beginPublication()
	if err != nil {
		return cur, nil, err
	}
	defer lock.Close()
	if uid := m.index.Current; uid != "" {
		i := m.find(uid)
		if i < 0 || !m.index.Items[i].IsProfile() {
			return cur, nil, ErrNotFound
		}
		cur = m.index.Items[i]
	}
	files, err := m.extensionFilesLocked(cur)
	if err == nil && cur.UID != "" {
		files[cur.UID], err = m.readContent(cur.UID)
	}
	return cur, files, err
}

func (m *Manager) extensionFilesLocked(cur Profile) (map[string][]byte, error) {
	ids := []string{GlobalMerge, GlobalScript, GlobalRules}
	for _, kind := range ExtensionKinds {
		ids = append(ids, cur.Option.Extension(kind))
	}
	files := make(map[string][]byte, len(ids))
	for _, uid := range ids {
		if uid == "" {
			continue
		}
		if m.find(uid) < 0 {
			return nil, fmt.Errorf("read %s: %w", uid, ErrNotFound)
		}
		data, err := m.readContent(uid)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", uid, err)
		}
		files[uid] = data
	}
	return files, nil
}

var errExtensionsChanged = errors.New("extensions changed during subscription validation")

// Check the effective candidate before publishing any bytes. Use the same
// isolated extension pipeline and guarded group cleanup. No core parsing,
// provider initialization or host DNS probing.
func (m *Manager) validateCandidate(ctx context.Context, p Profile, cfg *yamlx.Map) (uint64, error) {
	m.mu.Lock()
	files, err := m.extensionFilesLocked(p)
	revision := m.extensionRevision
	m.mu.Unlock()
	if err != nil {
		return 0, err
	}
	in := Inputs{}
	if m.CandidateInputs != nil {
		in = m.CandidateInputs(p.UID)
	}
	rt := &Runtime{ProfileUID: p.UID, ProfileName: p.Name}
	_, err = rt.enhance(ctx, in, p, files, cfg, true)
	if err != nil {
		// Never persist script exceptions, URLs or subscription values in LastError.
		return 0, errors.New("invalid subscription configuration after extensions")
	}
	return revision, ctx.Err()
}

// CurrentGeneration fences a prepared runtime against intervening edits.
func (m *Manager) CurrentGeneration(g uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return g == m.activeRevision
}

// Generate builds the runtime configuration of the current profile.
func (m *Manager) Generate(ctx context.Context, in Inputs) (*Runtime, error) {
	rt := &Runtime{Logs: map[string][]enhance.LogEntry{}}
	content := []byte(emptyProfile)
	m.mu.Lock()
	cur, files, err := m.runtimeSnapshotLocked()
	rt.pending, rt.Generation = m.pending, m.activeRevision
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	ok := cur.UID != ""
	rt.Bare = !ok && in.Tailnet == nil && in.EasyTier == nil
	if !ok && !rt.Bare {
		content = []byte(meshProfile)
	}
	if rt.Bare && in.Base.Mode == "global" {
		// mihomo's synthetic GLOBAL group starts with DIRECT.
		in.Base.Mode = "rule"
	}
	if ok {
		content = files[cur.UID]
		rt.ProfileUID, rt.ProfileName = cur.UID, cur.Name
	}
	rt.ContentHash = sha256.Sum256(content)
	cfg, err := parseProfile(content)
	if err == nil && cur.Type == TypeRemote {
		// A legacy index or a synced item may predate download validation.
		// Never let an empty subscription become an implicit DIRECT route.
		err = validateSource(cfg)
		if err == nil {
			err = checkFeedTargets(cfg, cur.URL)
		}
	}
	if err != nil {
		return rt, fmt.Errorf("%s: %w: %w", rt.ProfileName, ErrInvalidYAML, err)
	}
	return rt.enhance(ctx, in, cur, files, cfg, false)
}

func (rt *Runtime) enhance(ctx context.Context, in Inputs, cur Profile, files map[string][]byte, cfg *yamlx.Map, candidate bool) (*Runtime, error) {
	ok := cur.UID != ""
	logf := func(uid string, entries ...enhance.LogEntry) {
		if !candidate && len(entries) > 0 {
			rt.Logs[uid] = append(rt.Logs[uid], entries...)
		}
	}
	remote := candidate || cur.Type == TypeRemote
	var source *groupMembers
	if remote {
		source = sourceMembers(cfg)
		source.stored = !candidate
	}
	rt.SubscriptionFronts = enhance.Dialers(cfg)
	if dns := cfg.Map("dns"); dns.Len() > 0 {
		rt.OwnDNS = true
	}

	// Lists first, on the profile as it came.
	if ok {
		for _, seq := range []struct{ kind, field string }{
			{TypeRules, "rules"}, {TypeProxies, "proxies"}, {TypeGroups, "proxy-groups"},
		} {
			uid := cur.Option.Extension(seq.kind)
			if uid == "" {
				continue
			}
			patch, err := enhance.ParseSeq(files[uid])
			if err != nil {
				return nil, fmt.Errorf("parse extension %s: %w", uid, err)
			}
			enhance.ApplySeq(cfg, seq.field, patch)
		}
	}

	// A remote subscription cannot choose the local interface on which
	// the app shares its proxy. Only the user's AllowLAN switch opts in.
	// Keep local profiles' deliberate interface restrictions intact.
	if remote {
		bind := "127.0.0.1"
		if in.Base.AllowLAN {
			bind = "*"
		}
		if cfg.Has("bind-address") && cfg.String("bind-address") != bind {
			logf("cleanup", enhance.DiscardedNotes([]string{"bind-address"})...)
		}
		cfg.Set("bind-address", bind)
		// LAN login policy belongs to this device. Do not expose feed
		// credentials to scripts or restore them in the owned snapshot.
		for _, key := range []string{"authentication", "skip-auth-prefixes"} {
			if cfg.Has(key) {
				cfg.Delete(key)
				logf("cleanup", enhance.DiscardedNotes([]string{key})...)
			}
		}
	}
	// The app's settings, which extensions cannot override.
	enhance.ApplyBase(cfg, in.Base)
	if in.Builtin {
		enhance.ApplyBuiltins(cfg)
	}
	applied := enhance.ApplyDNSOverride(cfg, in.DNS)
	owned := in.Base.Capture(cfg, applied)

	// Global extensions, then the profile's. Install app rule sets and
	// quick rules afterwards so scripts cannot silently replace them.
	var exts []struct{ uid, kind string }
	exts = append(exts,
		struct{ uid, kind string }{GlobalMerge, TypeMerge},
		struct{ uid, kind string }{GlobalScript, TypeScript})
	if ok {
		if uid := cur.Option.Merge; uid != "" {
			exts = append(exts, struct{ uid, kind string }{uid, TypeMerge})
		}
		if uid := cur.Option.Script; uid != "" {
			exts = append(exts, struct{ uid, kind string }{uid, TypeScript})
		}
	}
	for _, e := range exts {
		data := files[e.uid]
		switch e.kind {
		case TypeMerge:
			patch, err := parseProfile(data)
			if err != nil {
				return nil, fmt.Errorf("parse extension %s: %w", e.uid, err)
			}
			if patch.Len() == 0 {
				continue
			}
			if err := enhance.Merge(cfg, patch); err != nil {
				return nil, fmt.Errorf("merge extension %s: %w", e.uid, err)
			}
		case TypeScript:
			if string(data) == templateScript {
				continue
			}
			out, logs, err := enhance.RunScript(ctx, string(data), cfg, rt.ProfileName)
			logf(e.uid, logs...)
			if err != nil {
				return nil, fmt.Errorf("run extension %s: %w", e.uid, err)
			}
			cfg = out
		}
		if changed := owned.Changed(cfg); len(changed) > 0 {
			logf(e.uid, enhance.DiscardedNotes(changed)...)
			owned.Enforce(cfg)
		}
	}
	enhance.ApplyRuleSets(cfg, in.Base.RuleSets)
	patch, err := enhance.ParseSeq(files[GlobalRules])
	if err != nil {
		return nil, fmt.Errorf("parse extension %s: %w", GlobalRules, err)
	}
	enhance.ApplySeq(cfg, "rules", patch)
	enhance.EnsureLANBind(cfg)
	enhance.ApplyLANAuth(cfg, in.Base.LANAuth)

	// Take extensions into account without matching private mesh adapters
	// injected below. Rebuild from the profile on every apply, including undo.
	if !candidate || len(in.Base.ProxyChains) > 0 {
		rt.Chains = enhance.ApplyProfileChains(cfg, rt.ProfileUID, in.Base.ProxyChains)
	}
	if in.EasyTier != nil {
		entries, err := enhance.ApplyMesh(cfg, in.Tailnet, *in.EasyTier)
		if err != nil {
			return nil, err
		}
		logf("mesh", entries...)
	} else if in.Tailnet != nil {
		logf("tailscale", enhance.ApplyTailscale(cfg, *in.Tailnet)...)
	}
	if remote {
		ruleCount := len(cfg.Slice("rules"))
		if err := validateEffective(cfg, source, func(entry enhance.LogEntry) { logf("cleanup", entry) }); err != nil {
			return rt, fmt.Errorf("%s: %w: %w", rt.ProfileName, ErrInvalidYAML, err)
		}
		if len(cfg.Slice("rules")) > ruleCount {
			logf("cleanup", enhance.LogEntry{Level: "warn", Message: "No final routing rule; unmatched traffic will be rejected in rule mode"})
		}
		if candidate {
			return nil, nil
		}
	}
	if in.Base.Tun.Enable && in.Base.Tun.DNSMode == "native" {
		logf("dns", enhance.AvoidSystemDNS(cfg)...)
	}
	if !remote {
		logf("cleanup", enhance.CleanupGroups(cfg)...)
	}
	logf("cleanup", enhance.GuardRuntimeWithDNS(cfg, applied)...)
	rt.Display = enhance.Sort(cfg)
	rt.Core = rt.Display.Clone()
	if in.Base.Tun.Enable {
		if up, stub := enhance.StubUpstreams(); stub {
			logf("dns", enhance.AvoidStubDNS(rt.Core, up)...)
		}
	}
	if t := in.Tailnet; t != nil && t.Mode == "embedded" {
		for _, p := range rt.Core.Slice("proxies") {
			if pm, ok := p.(*yamlx.Map); ok && pm.String("name") == t.ProxyName && pm.String("type") == "tailscale" {
				*pm = *yamlx.MapOf("name", t.ProxyName, "type", "reject")
			}
		}
	}
	return rt, nil
}
