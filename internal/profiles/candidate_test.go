package profiles

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/enhance"
)

const candidateNode = "proxies: [{name: node, type: socks5, server: 192.0.2.1, port: 1080}]\n"

func candidateServer(t *testing.T, initial string) (string, func(string)) {
	t.Helper()
	var body atomic.Value
	body.Store(initial)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, body.Load())
	}))
	t.Cleanup(s.Close)
	return s.URL, func(next string) { body.Store(next) }
}

func TestRuntimeRechecksStoredRemote(t *testing.T) {
	m := newManager(t)
	url, _ := candidateServer(t, sub)
	p, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: url})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetContent(p.UID, []byte("proxies: []\nrules: ['MATCH,DIRECT']")); err == nil {
		t.Fatal("accepted replacement without an exit")
	}
	for _, body := range []string{"proxies: []\nrules: ['MATCH,DIRECT']", candidateNode + "PrOxIeS: []", candidateNode + "rules: ['MATCH,missing']"} {
		if err := m.UpsertItem(&p, p.UID, []byte(body)); err != nil {
			t.Fatal(err)
		}
		rt, err := m.Generate(t.Context(), Inputs{})
		if !errors.Is(err, ErrInvalidYAML) || rt == nil || rt.Core != nil {
			t.Fatalf("legacy subscription was not isolated: %v", err)
		}
	}
	if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
		t.Fatal(err)
	}
	if err := m.SetContent(GlobalScript, []byte(`function main(c) { c.proxies=[]; c['proxy-groups']=[]; c.rules=['MATCH,DIRECT']; return c; }`)); err != nil {
		t.Fatal(err)
	}
	if rt, err := m.Generate(t.Context(), Inputs{}); !errors.Is(err, ErrInvalidYAML) || rt == nil || rt.Core != nil {
		t.Fatal("extension stripped all exits", err)
	}
}

func TestRemoteCandidateNeverPublishesInvalidBody(t *testing.T) {
	url, serve := candidateServer(t, sub)
	m := newManager(t)
	ctx := t.Context()
	p, err := m.Create(ctx, NewProfile{Type: TypeRemote, URL: url})
	if err != nil {
		t.Fatal(err)
	}
	serve(candidateNode)
	p, err = m.Update(ctx, p.UID, nil)
	if err != nil {
		t.Fatal(err)
	}
	changes := 0
	m.OnSyncChange = func() { changes++ }
	for _, body := range []string{
		"proxies: []\nrules: ['MATCH,DIRECT']",
		"proxies: [{name: d, type: direct}]",
		candidateNode + "PrOxIeS: []",
		candidateNode + "dns: {}\nDNS: {}",
		candidateNode + "proxy-groups: [{name: g, type: select, proxies: [node, missing]}]",
		candidateNode + "proxy-groups: [{name: g, type: select, proxies: []}]",
		candidateNode + "proxy-groups: [{name: g, type: select, filter: x, empty-fallback: REJECT}]",
		candidateNode + "proxy-groups: [{name: g, type: select, use: [missing], proxies: [node]}]",
		candidateNode + "proxy-groups: [{name: g, type: select, include-all-providers: true}]",
		candidateNode + "proxy-groups: [{name: g, type: select, include-all: true, empty-fallback: missing}]",
		candidateNode + "proxy-groups: [{name: a, type: select, proxies: [b]}, {name: b, type: select, proxies: [a]}]",
		candidateNode + "proxy-groups: [{name: g, type: select, proxies: [node]}, {name: g, type: select, proxies: [DIRECT]}]",
		candidateNode + "rules: ['MATCH,missing-secret']",
		candidateNode + "rules: ['DOMAIN,example.invalid,node']",
		candidateNode + "rules: ['MATCH,PASS']",
		candidateNode + "proxy-groups: [{name: g, type: select, proxies: [node], Proxies: [DIRECT]}]",
		candidateNode + "proxy-groups: [{name: g, type: url-test, include-all: true, filter: '('}]",
		candidateNode + "rules: ['DOMAIN,example.invalid']",
		candidateNode + "rules: ['IP-CIDR,192.0.2.0/24,missing,no-resolve']",
		candidateNode + "rules: ['RULE-SET,missing,node']",
		candidateNode + "rules: ['AND,((RULE-SET,missing),(NETWORK,TCP)),node']",
		candidateNode + "rules: ['SUB-RULE,(NETWORK,TCP),missing']",
		candidateNode + "sub-rules: {foo: ['MATCH,missing']}",
		candidateNode + "sub-rules: {foo: ['SUB-RULE,(NETWORK,TCP),foo']}",
		strings.Replace(candidateNode, "port: 1080", "port: 1080, dialer-proxy: missing", 1),
	} {
		serve(body)
		if _, err := m.Create(ctx, NewProfile{Type: TypeRemote, URL: url + "/new"}); err == nil {
			t.Fatalf("created %s", body)
		}
		if _, err := m.Update(ctx, p.UID, nil); err == nil {
			t.Fatalf("updated to %s", body)
		}
		q, _ := m.Current()
		got, _ := m.Content(q.UID)
		previous, err := m.sealer.ReadFile(m.prevPath(q.UID), prevLabel(q.UID))
		if err != nil || string(got) != candidateNode || string(previous) != sub || len(m.List().Items) != 4 || changes != 0 || q.UID != p.UID || q.Prev != p.Prev || q.LastError == "" || strings.Contains(q.LastError, "secret") {
			t.Fatalf("invalid candidate affected stored profile: %+v, %v", q, err)
		}
	}
}

func TestRemoteCandidateAcceptsDynamicAndPartialInputs(t *testing.T) {
	url, serve := candidateServer(t, sub)
	m := newManager(t)
	for i, body := range []string{
		candidateNode,
		strings.Replace(candidateNode, "proxies", "Proxies", 1),
		"proxies: [{name: 123, type: hysteria2, server: host, port: 0, ports: '500,501-510'}]\nproxy-groups: [{name: g, type: select, proxies: ['123']}]",
		"proxies: [{name: hop, type: hysteria, server: host, port: 0, ports: '500,501-510'}]",
		"proxies: [{name: hop, type: mieru, server: host, port: 0, port-range: 501-510}]",
		"proxy-providers: {One: {type: file, path: missing.yaml}, one: {type: http, url: '" + url + "/unread'}}\nproxy-groups: [{name: sel, type: select, use: [One, one]}, {name: all, type: fallback, Include-All-Providers: true}]",
		candidateNode + `proxy-groups:
  - {name: top, type: select, proxies: [later, DIRECT, REJECT-DROP]}
  - {name: later, type: url-test, include-all-proxies: true, filter: '^never$'}
rule-providers: {local: {type: inline, behavior: domain, payload: [example.invalid]}}
sub-rules: {tcp: ['RULE-SET,local,top', 'MATCH,GLOBAL']}
rules: ['SUB-RULE,(NETWORK,TCP),tcp', 'AND,((RULE-SET,local),(NETWORK,UDP)),node', 'DOMAIN-REGEX,abc{1,3},top', 'GEOIP,CN,DIRECT,no-resolve', 'MATCH,top']`,
	} {
		serve(body)
		p, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: fmt.Sprintf("%s/%d", url, i)})
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if _, err := m.Update(t.Context(), p.UID, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, body := range []string{"rules: ['MATCH,DIRECT']", "proxies: []", "proxy-groups: []"} {
		if _, err := m.Create(t.Context(), NewProfile{Type: TypeLocal, Content: body}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Create(t.Context(), NewProfile{Type: TypeLocal, Content: candidateNode + "PROXIES: []"}); err == nil {
		t.Fatal("accepted ambiguous top-level mapping")
	}
}

func TestCandidateUsesTargetExtensionsBeforeCleanup(t *testing.T) {
	m := newManager(t)
	ctx := t.Context()
	first, err := m.Create(ctx, NewProfile{Type: TypeLocal})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetContent(GlobalMerge, []byte("append-proxies: [{name: front, type: direct}]")); err != nil {
		t.Fatal(err)
	}
	url, serve := candidateServer(t, candidateNode+"rules: ['MATCH,front']")
	p, err := m.Create(ctx, NewProfile{Type: TypeRemote, URL: url})
	if err != nil {
		t.Fatal(err)
	}
	for kind, ext := range map[string]string{
		TypeGroups: `append: [{name: added, type: select, proxies: [front, node]}]`,
		TypeScript: `function main(c) { c.rules.push('MATCH,added'); return c }`,
	} {
		id, err := m.Extension(p.UID, kind)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.SetContent(id, []byte(ext)); err != nil {
			t.Fatal(err)
		}
	}
	m.CandidateInputs = func(uid string) Inputs {
		if uid != p.UID || m.List().Current != first.UID {
			t.Fatal("validated wrong profile or switched to candidate")
		}
		return Inputs{Base: enhance.Base{RuleSets: []enhance.RuleSet{{ID: "local", Enabled: true, Policy: "DIRECT", URL: url}}}}
	}
	good := candidateNode + "rules: ['RULE-SET,user-local,added']"
	serve(good)
	if _, err := m.Update(ctx, p.UID, nil); err != nil {
		t.Fatal(err)
	}
	serve(strings.Replace(good, "name: node", "name: replacement", 1))
	if _, err := m.Update(ctx, p.UID, nil); err == nil {
		t.Fatal("published a body breaking an attached group")
	}
	if got, _ := m.Content(p.UID); string(got) != good {
		t.Fatal("original body replaced")
	}
	serve(good + "# next")
	m.CandidateInputs = func(string) Inputs {
		if err := m.SetContent(GlobalRules, []byte("append: ['MATCH,DIRECT']")); err != nil {
			t.Fatal(err)
		}
		return Inputs{Base: enhance.Base{RuleSets: []enhance.RuleSet{{ID: "local", Enabled: true, Policy: "DIRECT", URL: url}}}}
	}
	if _, err := m.Update(ctx, p.UID, nil); !errors.Is(err, errExtensionsChanged) {
		t.Fatalf("published against obsolete extensions: %v", err)
	}
}

func TestRollbackNeedsUnconfirmedChangedGeneration(t *testing.T) {
	url, serve := candidateServer(t, sub)
	m := newManager(t)
	ctx := t.Context()
	p, err := m.Create(ctx, NewProfile{Type: TypeRemote, URL: url})
	if err != nil {
		t.Fatal(err)
	}
	update := func(body string) *Runtime {
		t.Helper()
		serve(body)
		if _, err := m.Update(ctx, p.UID, nil); err != nil {
			t.Fatal(err)
		}
		rt, err := m.Generate(ctx, Inputs{})
		if err != nil {
			t.Fatal(err)
		}
		return rt
	}
	check := func(ctx context.Context, uid string, hash [32]byte, want bool) {
		t.Helper()
		_, ok, err := m.RollbackFailed(ctx, uid, hash, time.Minute)
		if err != nil || ok != want {
			t.Fatalf("rollback=%v want=%v err=%v", ok, want, err)
		}
	}
	old := update(candidateNode)
	check(ctx, p.UID, old.ContentHash, false)
	check(old.RollbackContext(ctx), "other", old.ContentHash, false)
	check(old.RollbackContext(ctx), p.UID, [32]byte{}, false)
	same := update(candidateNode)
	check(old.RollbackContext(ctx), p.UID, old.ContentHash, false)
	check(same.RollbackContext(ctx), p.UID, same.ContentHash, false)
	update(sub)
	fresh := update(candidateNode)
	m.ConfirmApplied(old)
	check(old.RollbackContext(ctx), p.UID, old.ContentHash, false)
	check(fresh.RollbackContext(ctx), p.UID, fresh.ContentHash, true)
	check(fresh.RollbackContext(ctx), p.UID, fresh.ContentHash, false)
	if _, err := m.Rollback(p.UID); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.Content(p.UID); string(got) != candidateNode {
		t.Fatal("manual undo lost")
	}
	check(fresh.RollbackContext(ctx), p.UID, fresh.ContentHash, false)
	confirmed := update(sub)
	m.ConfirmApplied(confirmed)
	check(confirmed.RollbackContext(ctx), p.UID, confirmed.ContentHash, false)
	edited := update(candidateNode)
	if err := m.SetContent(p.UID, []byte(candidateNode)); err != nil {
		t.Fatal(err)
	}
	check(edited.RollbackContext(ctx), p.UID, edited.ContentHash, false)
	bad := []byte("proxies: [")
	if err := m.UpsertItem(&p, p.UID, bad); err != nil {
		t.Fatal(err)
	}
	rt, err := m.Generate(ctx, Inputs{})
	if !errors.Is(err, ErrInvalidYAML) || rt == nil || rt.ProfileUID != p.UID || rt.ContentHash != sha256.Sum256(bad) || rt.Core != nil {
		t.Fatalf("missing failed identity: %v, %v", rt, err)
	}
}
