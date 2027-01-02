package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/profiles"
)

func TestProfileRetryIntent(t *testing.T) {
	for _, op := range []string{"create", "paste", "refresh", "refresh all", "agent refresh", "agent create", "wifi activate", "agent activate", "agent reapply"} {
		t.Run(op, func(t *testing.T) {
			a, _ := startupApp(t, nil)
			a.ready = make(chan struct{})
			close(a.ready)
			// Isolate the actual service entry points from GUI and network state.
			a.applyRetry = &applyRecovery{timer: time.AfterFunc(time.Hour, func() {})}
			defer a.applyRetry.timer.Stop()
			api := Profiles{a}
			ctx := t.Context()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(syncSubscription("ok")) }))
			defer srv.Close()
			var err error
			p := profiles.Profile{UID: "demo", Type: profiles.TypeRemote, Name: "demo", URL: srv.URL}
			prev, _ := a.profiles.Current()
			if op == "create" || op == "paste" || op == "agent create" {
				if err = a.profiles.Delete(prev.UID); err != nil {
					t.Fatal(err)
				}
			} else {
				putPeerItem(t, a, p, "ok")
			}
			if op == "refresh" || op == "refresh all" || op == "agent refresh" {
				if err = a.profiles.SetCurrent(p.UID); err != nil {
					t.Fatal(err)
				}
			}
			manual := false
			switch op {
			case "create", "agent create":
				manual = op == "create"
				if !manual {
					ctx = from(ctx, "agent")
				}
				_, err = api.Create(ctx, profiles.NewProfile{Type: profiles.TypeLocal})
			case "paste":
				manual = true
				_, err = api.importText(ctx, string(syncSubscription("ok")))
			case "refresh", "agent refresh":
				manual = op == "refresh"
				if !manual {
					ctx = from(ctx, "agent")
				}
				_, err = api.Update(ctx, p.UID, nil)
			case "refresh all":
				manual = true
				var failed map[string]string
				failed, err = api.UpdateAll(ctx)
				if len(failed) > 0 {
					t.Fatal(failed)
				}
			case "agent activate", "wifi activate", "agent reapply":
				src := "agent"
				if op == "wifi activate" {
					src = "wifi"
				}
				ctx = from(ctx, src)
				before, genErr := a.profiles.Generate(ctx, a.inputs(a.settings.Get()))
				if genErr != nil {
					t.Fatal(genErr)
				}
				if op == "agent reapply" {
					err = (Core{a}).Reapply(ctx)
				} else {
					err = api.Activate(ctx, p.UID)
				}
				if !errors.Is(err, errApplyDeferred) {
					t.Fatal("reported uncommitted operation as success", err)
				}
				if cur, _ := a.profiles.Current(); cur.UID != prev.UID || !a.profiles.CurrentGeneration(before.Generation) {
					t.Fatal("deferred activation changed current or consumed receipt generation")
				}
				err = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			a.reapply.Lock()
			defer a.reapply.Unlock()
			if a.reapply.timer != nil {
				a.reapply.timer.Stop()
			}
			if a.reapply.explicit != manual || (manual && !a.reapply.profile) {
				t.Fatal("wrong retry intent", a.reapply.explicit)
			}
		})
	}
}

func TestUpdateAllDoesNotReportCancelledSuccess(t *testing.T) {
	a, _ := startupApp(t, nil)
	a.ready = make(chan struct{})
	close(a.ready)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cancel() }))
	defer srv.Close()
	for _, id := range []string{"one", "two"} {
		putPeerItem(t, a, profiles.Profile{UID: id, Type: profiles.TypeRemote, Name: id, URL: srv.URL + "/" + id}, "ok")
	}
	failed, err := (Profiles{a}).UpdateAll(ctx)
	if !errors.Is(err, context.Canceled) || len(failed) != 2 {
		t.Fatal("incomplete refresh misreported", err, failed)
	}
}
