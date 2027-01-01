package profiles

import (
	"strings"
	"testing"

	"github.com/metacubex/mihomo/rules"
	"github.com/mygo-clash/mygo-clash/internal/yamlx"
)

func TestRefreshStaleExtensionMembers(t *testing.T) {
	for kind, ext := range map[string]string{
		TypeGroups: `append: [{name: custom, type: select, proxies: [gone, node]}]`,
		TypeMerge:  `append-proxy-groups: [{name: custom, type: select, proxies: [gone, node]}]`,
		TypeScript: `function main(c) { c['proxy-groups'] = [{name:'custom',type:'select',proxies:['gone','node']}]; return c }`,
	} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			m := newManager(t)
			initial := strings.Replace(candidateNode, "proxies: [", "proxies: [{name: gone, type: socks5, server: 192.0.2.2, port: 1080}, ", 1)
			url, serve := candidateServer(t, initial)
			p, err := m.Create(ctx, NewProfile{Type: TypeRemote, URL: url})
			if err != nil {
				t.Fatal(err)
			}
			id, err := m.Extension(p.UID, kind)
			if err != nil {
				t.Fatal(err)
			}
			if err = m.SetContent(id, []byte(ext)); err != nil {
				t.Fatal(err)
			}
			for _, body := range []string{candidateNode, initial} {
				serve(body)
				if _, err = m.Update(ctx, p.UID, nil); err != nil {
					t.Fatal(err)
				}
				rt, err := m.Generate(ctx, Inputs{})
				if err != nil {
					t.Fatal(err)
				}
				members := rt.Core.Slice("proxy-groups")[0].(*yamlx.Map).Slice("proxies")
				logs := rt.Logs["cleanup"]
				if body == candidateNode {
					if len(members) != 1 || members[0] != "node" || len(logs) == 0 || logs[0].Level != "warn" || !strings.Contains(logs[0].Message, "gone") {
						t.Fatalf("members=%v logs=%v", members, logs)
					}
				} else if len(members) != 2 || members[0] != "gone" {
					t.Fatalf("extension was changed: %v", members)
				}
			}
		})
	}
}

func TestStaleExtensionCannotDegradeGroup(t *testing.T) {
	ctx := t.Context()
	m := newManager(t)
	url, serve := candidateServer(t, candidateNode)
	p, err := m.Create(ctx, NewProfile{Type: TypeRemote, URL: url})
	if err != nil {
		t.Fatal(err)
	}
	id, err := m.Extension(p.UID, TypeGroups)
	if err != nil {
		t.Fatal(err)
	}
	serve(candidateNode + "proxy-providers: {P: {type: inline, payload: [{name: inner, type: socks5, server: 192.0.2.2, port: 1080}]}}")
	for _, members := range []string{
		"[gone]", "[gone, DIRECT]", "[gone, DIRECT, node]", "[gone, COMPATIBLE]",
		"[gone, node, custom]", "[gone, node], use: [missing]", "[gone, node], exclude-type: socks5",
	} {
		if err := m.SetContent(id, []byte("append: [{name: custom, type: select, proxies: "+members+"}]")); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Update(ctx, p.UID, nil); err == nil {
			t.Errorf("published %s", members)
		}
		if _, err := m.Generate(ctx, Inputs{}); err == nil {
			t.Errorf("generated %s", members)
		}
	}
	if err := m.SetContent(id, []byte("append: [{name: custom, type: select, proxies: [inner, node], use: [P]}]")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Update(ctx, p.UID, nil); err == nil {
		t.Fatal("accepted inline provider member as a top-level proxy")
	}
}

func TestRemoteNumericNodeSurvivesCleanup(t *testing.T) {
	m := newManager(t)
	url, _ := candidateServer(t, strings.Replace(candidateNode, "name: node", "name: 123", 1)+"proxy-groups: [{name: g, type: select, proxies: ['123']}]\n")
	if _, err := m.Create(t.Context(), NewProfile{Type: TypeRemote, URL: url}); err != nil {
		t.Fatal(err)
	}
	rt, err := m.Generate(t.Context(), Inputs{})
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.Core.Slice("proxy-groups")[0].(*yamlx.Map).Slice("proxies"); len(got) != 1 || got[0] != "123" {
		t.Fatal(got)
	}
}

func TestLogicConditionMatchesCore(t *testing.T) {
	for _, payload := range []string{`((DOMAIN-REGEX,^api\([0-9]+\)\.example$),(DST-PORT,443))`, `((DOMAIN-REGEX,^api\(.+),(DST-PORT,443))`, `(DOMAIN,example.invalid),(NETWORK,TCP)`} {
		_, err := rules.ParseRule("AND", payload, "node", nil, nil)
		if got := validCondition("AND", payload, nil, 0); got != (err == nil) {
			t.Errorf("%s: valid=%v core=%v", payload, got, err)
		}
	}
}
