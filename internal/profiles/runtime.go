package profiles

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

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
	var cur Profile
	ids := []string{GlobalMerge, GlobalScript, GlobalRules}
	if uid := m.index.Current; uid != "" {
		i := m.find(uid)
		if i < 0 || !m.index.Items[i].IsProfile() {
			return cur, nil, ErrNotFound
		}
		cur = m.index.Items[i]
		ids = append(ids, uid, cur.Option.Merge, cur.Option.Script)
		for _, kind := range []string{TypeRules, TypeProxies, TypeGroups} {
			ids = append(ids, cur.Option.Extension(kind))
		}
	}
	files := make(map[string][]byte, len(ids))
	for _, uid := range ids {
		if uid == "" {
			continue
		}
		if m.find(uid) < 0 {
			return cur, nil, fmt.Errorf("read %s: %w", uid, ErrNotFound)
		}
		data, err := m.readContent(uid)
		if err != nil {
			return cur, nil, fmt.Errorf("read %s: %w", uid, err)
		}
		files[uid] = data
	}
	return cur, files, nil
}

// Generate builds the runtime configuration of the current profile.
func (m *Manager) Generate(ctx context.Context, in Inputs) (*Runtime, error) {
	rt := &Runtime{Logs: map[string][]enhance.LogEntry{}}
	logf := func(uid string, entries ...enhance.LogEntry) {
		if len(entries) > 0 {
			rt.Logs[uid] = append(rt.Logs[uid], entries...)
		}
	}
	content := []byte(emptyProfile)
	cur, files, err := m.runtimeSnapshot()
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
	cfg, err := yamlx.Parse(content)
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %w", rt.ProfileName, ErrInvalidYAML, err)
	}
	cfg = enhance.LowercaseKeys(cfg)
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
			patch, err := yamlx.Parse(data)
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
	rt.Chains = enhance.ApplyProfileChains(cfg, rt.ProfileUID, in.Base.ProxyChains)
	if in.EasyTier != nil {
		entries, err := enhance.ApplyMesh(cfg, in.Tailnet, *in.EasyTier)
		if err != nil {
			return nil, err
		}
		logf("mesh", entries...)
	} else if in.Tailnet != nil {
		logf("tailscale", enhance.ApplyTailscale(cfg, *in.Tailnet)...)
	}
	if in.Base.Tun.Enable && in.Base.Tun.DNSMode == "native" {
		logf("dns", enhance.AvoidSystemDNS(cfg)...)
	}
	logf("cleanup", enhance.CleanupGroups(cfg)...)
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
