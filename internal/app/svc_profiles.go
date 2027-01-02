package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/liyue201/goqr"
	_ "golang.org/x/image/bmp"
	_ "golang.org/x/image/webp"

	"github.com/mygo-clash/mygo-clash/internal/config"
	"github.com/mygo-clash/mygo-clash/internal/enhance"
	"github.com/mygo-clash/mygo-clash/internal/profiles"
	"github.com/mygo-clash/mygo-clash/internal/secure"
	"github.com/mygo-clash/mygo-clash/internal/tools"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

// ProfilesView is the list of profiles the page shows.
type ProfilesView struct {
	Current string             `json:"current"`
	Items   []profiles.Profile `json:"items"`
	// NextUpdates is when remote profiles update next, by UID.
	NextUpdates map[string]time.Time `json:"nextUpdates"`
	// DNS reports, by UID, whether the DNS override applies.
	DNS map[string]bool `json:"dns"`
}

func (a *App) profilesView() ProfilesView {
	idx := a.profiles.List()
	st := a.settings.Get()
	v := ProfilesView{Current: idx.Current, Items: []profiles.Profile{}, NextUpdates: map[string]time.Time{}, DNS: map[string]bool{}}
	for _, p := range idx.Items {
		if !p.IsProfile() {
			continue
		}
		v.Items = append(v.Items, p)
		if t := a.profiles.NextUpdate(p.UID); !t.IsZero() {
			v.NextUpdates[p.UID] = t
		}
		v.DNS[p.UID] = a.dnsOverride(st, p.UID)
	}
	return v
}

// Profiles manages profiles and their extensions.
type Profiles struct{ a *App }

// List returns the profiles.
func (s Profiles) List(ctx context.Context) (ProfilesView, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return ProfilesView{}, err
	}
	return s.a.profilesView(), nil
}

// Create creates a profile: a remote one downloads first.
func (s Profiles) Create(ctx context.Context, np profiles.NewProfile) (profiles.Profile, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return profiles.Profile{}, err
	}
	p, err := s.a.profiles.Create(ctx, np)
	if err != nil {
		return p, err
	}
	s.queueManualProfile(ctx, p.UID, false)
	return p, nil
}

// A manual refresh of unchanged bytes is also a retry when the prior
// apply is pending. A successful, healthy no-op download is not a reload.
func (s Profiles) queueManualProfile(ctx context.Context, uid string, refresh bool) {
	if !manualApply(ctx) || ctx.Err() != nil {
		return
	}
	if cur, ok := s.a.profiles.Current(); !ok || cur.UID != uid {
		return
	}
	if refresh {
		s.a.applyMu.Lock()
		pending := s.a.applyPaused != nil || s.a.applyRetry != nil
		s.a.applyMu.Unlock()
		if !pending {
			return
		}
	}
	s.a.queueApply(false, true)
}

// ImportFile asks for a file and creates a local profile from it.
func (s Profiles) ImportFile(ctx context.Context) (*profiles.Profile, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return nil, err
	}
	paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
		Parent:  mygo.CallerWindow(ctx),
		Title:   tr(s.a, "importFile"),
		Filters: []mygo.FileFilter{{Name: "YAML", Extensions: []string{"yaml", "yml", "txt"}}},
	})
	if err != nil || len(paths) == 0 {
		return nil, err
	}
	f, err := os.Open(paths[0])
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, profiles.MaxSubscription+1))
	if err != nil {
		return nil, err
	}
	if len(data) > profiles.MaxSubscription {
		return nil, fmt.Errorf("the profile is larger than %d MiB", profiles.MaxSubscription>>20)
	}
	name := strings.TrimSuffix(filepath.Base(paths[0]), filepath.Ext(paths[0]))
	p, err := s.a.profiles.Create(ctx, profiles.NewProfile{Type: profiles.TypeLocal, Name: name, Content: string(data)})
	if err != nil {
		return nil, err
	}
	s.queueManualProfile(ctx, p.UID, false)
	return &p, nil
}

// One result for paste and QR. Remote subscriptions are drafts, not
// downloads: the normal profile dialog chooses the route before any I/O.
type profileImport struct {
	local  *profiles.Profile
	remote string
}

func (s Profiles) importQRCode(ctx context.Context) (*profileImport, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return nil, err
	}
	paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
		Parent:  mygo.CallerWindow(ctx),
		Title:   tr(s.a, "importQRCode"),
		Filters: []mygo.FileFilter{{Name: "Images", MIMETypes: []string{"image/*"}}},
	})
	if err != nil || len(paths) == 0 {
		return nil, err
	}
	f, err := os.Open(paths[0])
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const maxImageBytes = 32 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxImageBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxImageBytes {
		return nil, errors.New("QR image exceeds file size limit")
	}
	text, err := decodeQRCode(data)
	if err != nil {
		return nil, err
	}
	return s.importText(ctx, text)
}

func (s Profiles) importText(ctx context.Context, text string) (*profileImport, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return nil, err
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, errors.New("the clipboard is empty")
	}
	if isSubscriptionURL(text) {
		return &profileImport{remote: text}, nil
	}
	p, err := s.a.profiles.Create(ctx, profiles.NewProfile{Type: profiles.TypeLocal, Name: "Imported profile", Content: text})
	if err != nil {
		return nil, err
	}
	s.queueManualProfile(ctx, p.UID, false)
	return &profileImport{local: &p}, nil
}

// isSubscriptionURL tells a subscription from an HTTP proxy shared as a
// link: a subscription is one line of http(s)://, while a proxy link names
// its user or itself (#name) and has no path or query.
func isSubscriptionURL(text string) bool {
	if strings.ContainsAny(text, "\r\n") {
		return false
	}
	u, err := url.Parse(text)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	proxyLink := (u.User != nil || u.Fragment != "") && strings.Trim(u.Path, "/") == "" && u.RawQuery == ""
	return !proxyLink
}

func decodeQRCode(data []byte) (string, error) {
	// Compressed size doesn't bound the decoder or QR scanner's pixel buffers.
	const maxPixels = 16 << 20
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("decode image: %w", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxPixels/cfg.Height {
		return "", errors.New("QR image exceeds pixel limit")
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("decode image: %w", err)
	}
	codes, err := goqr.Recognize(img)
	if err != nil {
		return "", fmt.Errorf("scan QR code: %w", err)
	}
	if len(codes) == 0 || strings.TrimSpace(string(codes[0].Payload)) == "" {
		return "", errors.New("no QR code found")
	}
	return string(codes[0].Payload), nil
}

// Update downloads a remote profile again; withProxy chooses the route
// (nil: follow the profile's saved choice).
func (s Profiles) Update(ctx context.Context, uid string, withProxy *bool) (profiles.Profile, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return profiles.Profile{}, err
	}
	_ = ProfilesEvent.Broadcast(s.a.profilesView())
	s.a.main.refresh()
	p, err := s.a.profiles.Update(ctx, uid, withProxy)
	if err == nil {
		s.queueManualProfile(ctx, uid, true)
		go s.a.checkQuotas()
	}
	return p, err
}

// UpdateAll updates every remote profile, and returns those that failed.
func (s Profiles) UpdateAll(ctx context.Context) (map[string]string, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return nil, err
	}
	var uids []string
	for _, p := range s.a.profiles.List().Items {
		if p.Type == profiles.TypeRemote {
			uids = append(uids, p.UID)
		}
	}
	failed := map[string]string{}
	started := s.a.profiles.UpdateBatch(ctx, uids, 0, 0, func(uid string, err error) {
		if err != nil {
			failed[uid] = err.Error()
		} else {
			s.queueManualProfile(ctx, uid, true)
		}
	})
	// Report undispatched UIDs without changing their persisted retry state.
	if err := ctx.Err(); err != nil {
		for _, uid := range uids[started:] {
			failed[uid] = err.Error()
		}
	}
	return failed, ctx.Err()
}

// Patch changes a profile's name, description, URL or options.
func (s Profiles) Patch(ctx context.Context, uid string, p profiles.Patch) (profiles.Profile, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return profiles.Profile{}, err
	}
	return s.a.profiles.Patch(uid, p)
}

// Delete deletes a profile and its extensions.
func (s Profiles) Delete(ctx context.Context, uid string) error {
	if err := s.a.waitReady(ctx); err != nil {
		return err
	}
	if !manualApply(ctx) {
		return s.a.profiles.DeleteAutomatic(uid)
	}
	return s.a.profiles.Delete(uid)
}

// Reorder orders the profiles.
func (s Profiles) Reorder(ctx context.Context, uids []string) error {
	if err := s.a.waitReady(ctx); err != nil {
		return err
	}
	return s.a.profiles.Reorder(uids)
}

// Activate makes a profile current and applies it. When the core rejects
// it, the previous profile stays current.
func (s Profiles) Activate(ctx context.Context, uid string) error {
	if err := s.a.waitReady(ctx); err != nil {
		return err
	}
	s.a.activateMu.Lock()
	defer s.a.activateMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	s.a.primeApplyRoutes(ctx)
	s.a.applyMu.Lock()
	defer s.a.applyMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	explicit := manualApply(ctx)
	if !explicit {
		// A deferred request must not even provisionally change the selection.
		// Undo would advance the generation twice and revoke a pending update.
		c := s.a.core.Control()
		s.a.refreshApplyEpoch(c)
		if s.a.deferApplyLocked(c) {
			return errApplyDeferred
		}
	}
	previousError := s.a.snapshot().ConfigError
	activation, err := s.a.profiles.BeginActivation(uid)
	if err != nil {
		return err
	}
	if err := s.a.applyLocked(ctx, applyPlan{explicit: explicit, activation: activation}); err != nil {
		var preserve *preserveIntentError
		if errors.As(err, &preserve) {
			return err
		}
		restored, undo := s.a.profiles.UndoActivation(activation)
		live := s.a.snapshot()
		cur, _ := s.a.profiles.Current()
		// A gated preflight rejection preserves the exact live revision.
		// In particular do not reset providers and open streams by replaying
		// the old YAML just to clear the failed selection.
		resume := restored && live.Ready && live.Core.GatedApply && live.ProfileUID == cur.UID
		if resume && !errors.Is(err, errApplyDeferred) {
			if p := s.a.applyRetry; p != nil && p.activation == activation {
				s.a.retireApplyRetry(p)
			}
			s.a.updateState(func(st *AppState) { st.ConfigError = previousError })
		}
		if undo != nil {
			return errors.Join(err, undo)
		}
		if !restored || resume || errors.Is(err, errApplyDeferred) {
			return err
		}
		return errors.Join(err, s.a.applyLocked(s.a.ctx, applyPlan{explicit: explicit}))
	}
	if s.a.settings.Get().AutoCloseConnections {
		if c := s.a.core.Client(); c != nil {
			closeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			_ = c.CloseAllConnections(closeCtx)
		}
	}
	return nil
}

// Content returns what an item holds: a profile's YAML, an extension's.
func (s Profiles) Content(ctx context.Context, uid string) (string, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return "", err
	}
	data, err := s.a.profiles.Content(uid)
	return string(data), err
}

// SaveContent replaces what an item holds, after checking it: profiles
// are checked by the core.
func (s Profiles) SaveContent(ctx context.Context, uid, content string) error {
	if err := s.a.waitReady(ctx); err != nil {
		return err
	}
	p, err := s.a.profiles.Get(uid)
	if err != nil {
		return err
	}
	if p.IsProfile() {
		if err := profiles.Check(p.Type, []byte(content)); err != nil {
			return fmt.Errorf("%s: %w", tr(s.a, "invalidProfile"), err)
		}
		if c := s.a.core.Client(); c != nil {
			if err := c.Validate(ctx, content); err != nil {
				return fmt.Errorf("%s: %w", tr(s.a, "invalidProfile"), err)
			}
		}
	}
	return s.a.profiles.SetContent(uid, []byte(content))
}

// Extension returns the UID of a profile's extension of a kind (rules,
// proxies, groups, merge, script), creating it the first time.
func (s Profiles) Extension(ctx context.Context, uid, kind string) (string, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return "", err
	}
	return s.a.profiles.Extension(uid, kind)
}

// Get returns an item.
func (s Profiles) Get(ctx context.Context, uid string) (profiles.Profile, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return profiles.Profile{}, err
	}
	return s.a.profiles.Get(uid)
}

// RuntimeYAML returns the configuration the core runs.
func (s Profiles) RuntimeYAML(ctx context.Context) (string, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return "", err
	}
	rt := s.a.runtimeConfig()
	if rt == nil {
		return "", errors.New(tr(s.a, "noRuntime"))
	}
	data, err := yamlx.Marshal(rt.Display)
	return string(data), err
}

// Logs returns what the extensions noted and printed at the last apply,
// by UID.
func (s Profiles) Logs(ctx context.Context) (map[string][]enhance.LogEntry, error) {
	if err := s.a.waitReady(ctx); err != nil {
		return nil, err
	}
	rt := s.a.runtimeConfig()
	if rt == nil {
		return map[string][]enhance.LogEntry{}, nil
	}
	return rt.Logs, nil
}

// NameLists are the names of a profile's proxies and groups.
type NameLists struct {
	Proxies []string `json:"proxies"`
	Groups  []string `json:"groups"`
	// Builtin are the policies every configuration has: DIRECT, REJECT...
	Builtin []string `json:"builtin"`
}

// Names returns the names of a profile's proxies and groups, for the
// extension editors.
func (s Profiles) Names(ctx context.Context, uid string) (NameLists, error) {
	data, err := s.a.profiles.Content(uid)
	if err != nil {
		return NameLists{}, err
	}
	cfg, err := yamlx.Parse(data)
	if err != nil {
		return NameLists{}, err
	}
	cfg = enhance.LowercaseKeys(cfg)
	p, g := enhance.ProxyNames(cfg)
	if p == nil {
		p = []string{}
	}
	if g == nil {
		g = []string{}
	}
	return NameLists{Proxies: p, Groups: g, Builtin: enhance.BuiltinPolicies}, nil
}

// HasDNS reports whether a profile configures DNS itself, which the DNS
// override would replace.
func (s Profiles) HasDNS(ctx context.Context, uid string) bool {
	data, err := s.a.profiles.Content(uid)
	if err != nil {
		return false
	}
	cfg, err := yamlx.Parse(data)
	return err == nil && enhance.LowercaseKeys(cfg).Map("dns").Len() > 0
}

// SetDNSOverride turns the DNS override on or off for a profile.
func (s Profiles) SetDNSOverride(ctx context.Context, uid string, on bool) error {
	_, err := s.a.updateSettings(ctx, func(st *config.Settings) { st.DNS.Profiles[uid] = on })
	if err == nil {
		_ = ProfilesEvent.Broadcast(s.a.profilesView())
		s.a.main.refresh()
	}
	return err
}

// Export saves an item's content to a file the user picks. The file is
// not encrypted.
func (s Profiles) Export(ctx context.Context, uid string) (string, error) {
	p, err := s.a.profiles.Get(uid)
	if err != nil {
		return "", err
	}
	data, err := s.a.profiles.Content(uid)
	if err != nil {
		return "", err
	}
	ext := ".yaml"
	if p.Type == profiles.TypeScript {
		ext = ".js"
	}
	path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{Parent: mygo.CallerWindow(ctx), DefaultPath: sanitizeFile(p.Name) + ext})
	if err != nil || path == "" {
		return "", err
	}
	return path, secure.WriteFileAtomic(path, data, 0o600)
}

func sanitizeFile(s string) string {
	s = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, strings.TrimSpace(s))
	if s == "" {
		s = "profile"
	}
	return s
}

// Templates returns the templates of new extensions, by kind.
func (s Profiles) Templates() map[string]string {
	return map[string]string{"script": enhance.ScriptTemplate}
}

// Seq reads a rules, proxies or groups extension.
func (s Profiles) Seq(ctx context.Context, uid string) (enhance.SeqPatch, error) {
	data, err := s.a.profiles.Content(uid)
	if err != nil {
		return enhance.SeqPatch{}, err
	}
	p, err := enhance.ParseSeq(data)
	if p.Prepend == nil {
		p.Prepend = []any{}
	}
	if p.Append == nil {
		p.Append = []any{}
	}
	if p.Delete == nil {
		p.Delete = []string{}
	}
	return p, err
}

// SaveSeq writes a rules, proxies or groups extension.
func (s Profiles) SaveSeq(ctx context.Context, uid string, p enhance.SeqPatch) error {
	doc := yamlx.NewMap()
	doc.Set("prepend", yamlx.FromStd(nonNil(p.Prepend)))
	doc.Set("append", yamlx.FromStd(nonNil(p.Append)))
	del := make([]any, len(p.Delete))
	for i, d := range p.Delete {
		del[i] = d
	}
	doc.Set("delete", del)
	data, err := yamlx.Marshal(doc)
	if err != nil {
		return err
	}
	return s.a.profiles.SetContent(uid, data)
}

func nonNil(v []any) []any {
	if v == nil {
		return []any{}
	}
	return v
}

// ParseLinks turns share links (vmess://, ss://, trojan://, vless://,
// hysteria2://, ..., or a base64 list of them) into proxies.
func (s Profiles) ParseLinks(text string) ([]map[string]any, error) {
	proxies, _ := profiles.ConvertLinks([]byte(strings.TrimSpace(text)))
	if len(proxies) == 0 {
		return nil, errors.New("no share link could be read")
	}
	return proxies, nil
}

// RulesOf returns the rules a profile has itself, for the rules editor.
func (s Profiles) RulesOf(ctx context.Context, uid string) ([]string, error) {
	data, err := s.a.profiles.Content(uid)
	if err != nil {
		return nil, err
	}
	cfg, err := yamlx.Parse(data)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, r := range enhance.LowercaseKeys(cfg).Slice("rules") {
		if str, ok := r.(string); ok {
			out = append(out, str)
		}
	}
	return out, nil
}

// SubStore lists the subscriptions and collections of a Sub-Store backend,
// and keeps its address. Never send the backend token through a proxy
// just because the origin failed.
func (s Profiles) SubStore(ctx context.Context, base string) ([]profiles.SubStoreItem, error) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if err := s.a.waitReady(ctx); err != nil {
		return nil, err
	}
	items, err := profiles.SubStoreList(ctx, tools.Client("", 15*time.Second, true), base)
	if err != nil {
		return nil, err
	}
	if s.a.settings.Get().Subscriptions.SubStore != base {
		_, _ = s.a.updateSettings(ctx, func(cs *config.Settings) { cs.Subscriptions.SubStore = base })
	}
	return items, nil
}
