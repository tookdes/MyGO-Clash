package tailnet

import (
	"net/http"
	"strings"
	"testing"

	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestTailnetPostNeverFollowsRedirects(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		calls := 0
		client := postClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: code, Header: http.Header{"Location": {"http://other.invalid/"}}, Body: http.NoBody}, nil
		}))
		resp, err := client.Post("http://peer.invalid/", "application/json", strings.NewReader("{}"))
		if err != nil || calls != 1 || resp.StatusCode != code {
			t.Fatalf("redirect %d: calls=%d, err=%v", code, calls, err)
		}
		resp.Body.Close()
	}
}

func TestNodeRetiresStoreAndClosesOff(t *testing.T) {
	n := NewNode(t.TempDir())
	n.cfg = &coreapi.TailscaleConfig{NodeID: "first"}
	original := []byte("first")
	n.store.load(map[string][]byte{"id": original})
	original[0] = 'X'
	old := n.store
	if err := old.WriteState("key", []byte("old")); err != nil {
		t.Fatal(err)
	}
	first := n.State()
	if first.NodeID != "first" || string(first.State["id"]) != "first" {
		t.Fatal("input aliases the live identity")
	}
	first.State["key"][0] = 'X'
	n.mu.Lock()
	n.stopLocked()
	n.cfg = &coreapi.TailscaleConfig{NodeID: "second"}
	n.mu.Unlock()
	if got := string(n.State().State["key"]); got != "old" {
		t.Fatalf("restart snapshot = %q", got)
	}
	n.store.load(nil)
	if err := n.store.WriteState("key", []byte("new")); err != nil {
		t.Fatal(err)
	}
	events, cancel := n.Watch()
	defer cancel()
	<-events
	if err := old.WriteState("key", []byte("late")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-events:
		t.Fatal("retired writer notified a new session")
	default:
	}
	if got := n.State(); got.NodeID != "second" || got.Version != first.Version+1 || string(got.State["key"]) != "new" {
		t.Fatalf("late write changed active state: %+v", got)
	}
	n.Close()
	n.Close()
	if s := n.State(); s.NodeID != "" || s.Version != 0 || len(s.State) != 0 {
		t.Fatal("closed node exported a previous identity")
	}
	if s := n.Status(); s.BackendState != "NoState" || s.Available || s.StateVersion != 0 {
		t.Fatalf("closed status: %+v", s)
	}
	if err := n.Login(t.Context(), "unused"); err != ErrOff {
		t.Fatalf("closed node allowed key restart: %v", err)
	}
}

func TestTailnetStatusDoesNotRepairDoubleRoot(t *testing.T) {
	for _, source := range []string{"system", "embedded"} {
		if s := FromStatus(&ipnstate.Status{MagicDNSSuffix: "team.example.."}, nil, source); s.MagicDNSSuffix != "" {
			t.Fatalf("%s repaired invalid suffix: %q", source, s.MagicDNSSuffix)
		}
	}
}
