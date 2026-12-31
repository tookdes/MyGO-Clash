package sysproxy

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
)

func TestGuardReconcile(t *testing.T) {
	want := Proxy{Enabled: true, Host: "127.0.0.1", Port: 7897}
	for _, tc := range []string{"stopped", "read error", "same", "different"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			g := Guard{cancel: cancel}
			writes := 0
			_, changed, err := g.reconcile(ctx, want, func() (Proxy, error) {
				switch tc {
				case "stopped":
					g.Stop()
				case "read error":
					return Proxy{}, errors.New("not available")
				case "same":
					return want, nil
				}
				return Proxy{}, nil
			}, func(p Proxy) error {
				writes++
				if !want.Matches(p) {
					t.Fatal(p)
				}
				return nil
			})
			if changed != (tc == "different") || changed != (writes == 1) || (err != nil) != (tc == "stopped" || tc == "read error") {
				t.Fatalf("changed=%v writes=%d err=%v", changed, writes, err)
			}
		})
	}
}

func TestPACHandler(t *testing.T) {
	s := PACServer{script: "DIRECT"}
	for _, tc := range []struct {
		method, path string
		code         int
	}{
		{"GET", "/commands/pac", 200}, {"HEAD", "/commands/pac", 200},
		{"POST", "/commands/pac", 405}, {"GET", "/other", 404},
	} {
		w := httptest.NewRecorder()
		s.servePAC(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.code || (w.Body.String() == s.script) != (tc.code == 200 && tc.method == "GET") {
			t.Fatalf("%+v: %d %q", tc, w.Code, w.Body.String())
		}
	}
}
