package profiles

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryScheduleAndRefreshNotifications(t *testing.T) {
	var status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch status.Load() {
		case 0:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 1:
			w.Header().Set("Subscription-Userinfo", "upload=10; download=20; total=100")
			w.Header().Set("Profile-Update-Interval", "12")
			fmt.Fprint(w, sub)
		case 2:
			fmt.Fprint(w, sub+"# changed\n")
		}
	}))
	defer srv.Close()
	m := newManager(t)
	p := Profile{UID: "remote", Type: TypeRemote, URL: srv.URL, Updated: 1}
	if err := m.UpsertItem(&p, p.UID, []byte(sub)); err != nil {
		t.Fatal(err)
	}
	calls := 0
	onSync := func() { calls++ }
	for _, minutes := range []int{5, 10, 20, 30, 30} {
		m.OnSyncChange = onSync
		start := time.Now()
		if _, err := m.Update(t.Context(), p.UID, nil); err == nil || calls != 0 {
			t.Fatalf("failure: err=%v calls=%d", err, calls)
		}
		next := m.NextUpdate(p.UID)
		failed := next.Add(-time.Duration(minutes) * time.Minute)
		if failed.Before(start) || failed.After(time.Now()) {
			t.Fatalf("next=%v, want %d minutes from failure", next, minutes)
		}
		reopened, err := Open(m.dir, m.sealer)
		if err != nil {
			t.Fatal(err)
		}
		m = reopened
		if !m.NextUpdate(p.UID).Equal(next) || len(m.Due(next.Add(-time.Nanosecond))) != 0 || !slices.Equal(m.Due(next), []string{p.UID}) {
			t.Fatalf("wrong retry boundary after restart: %v", m.NextUpdate(p.UID))
		}
	}
	data, err := json.Marshal(m.List())
	if err != nil || bytes.Contains(data, []byte("retries")) || bytes.Contains(data, []byte("failedAt")) {
		t.Fatalf("public index: %s, %v", data, err)
	}
	m.OnSyncChange = onSync
	status.Store(1)
	updated, err := m.Update(t.Context(), p.UID, nil)
	if err != nil || updated.LastError != "" || updated.Usage == nil || calls != 0 || !m.NextUpdate(p.UID).Equal(time.Unix(updated.Updated, 0).Add(12*time.Hour)) {
		t.Fatalf("manual refresh: %+v err=%v calls=%d", updated, err, calls)
	}
	status.Store(2)
	if _, err := m.Update(t.Context(), p.UID, nil); err != nil || calls != 1 {
		t.Fatalf("changed refresh: err=%v calls=%d", err, calls)
	}
	if _, err := m.Rollback(p.UID); err != nil || calls != 2 {
		t.Fatalf("rollback: err=%v calls=%d", err, calls)
	}
}

func TestLocalSyncChanges(t *testing.T) {
	m := newManager(t)
	calls := 0
	m.OnSyncChange = func() {
		_ = m.List() // must be outside the manager lock
		calls++
	}
	check := func(err error, want int) {
		t.Helper()
		if err != nil || calls != want {
			t.Fatalf("err=%v calls=%d, want %d", err, calls, want)
		}
	}
	p, err := m.Create(t.Context(), NewProfile{Type: TypeLocal})
	check(err, 1)
	name := "renamed"
	_, err = m.Patch(p.UID, Patch{Name: &name})
	check(err, 2)
	_, err = m.Patch(p.UID, Patch{Name: &name})
	check(err, 2)
	check(m.SetContent(p.UID, []byte(sub)), 3)
	check(m.SetContent(p.UID, []byte(sub)), 3)
	_, err = m.Extension(p.UID, TypeMerge)
	check(err, 4)
	_, err = m.Extension(p.UID, TypeMerge)
	check(err, 4)
	check(m.Reorder([]string{p.UID}), 5)
	check(m.Reorder([]string{p.UID}), 5)
	other := Profile{UID: "other", Type: TypeLocal}
	check(m.UpsertItem(&other, other.UID, []byte(sub)), 5)
	check(m.SetCurrentQuiet(other.UID), 5)
	check(m.ReorderFromSync([]string{other.UID}), 5)
	check(m.DeleteFromSync(other.UID), 5)
	b, err := m.Export()
	check(err, 5)
	check(m.Import(b), 5)
	check(m.Delete(p.UID), 6)
	// Restore a fresh item rather than reusing the imported index slice.
	check(m.Import(Bundle{Index: Index{Items: []Profile{other}}, Contents: map[string][]byte{other.UID: []byte(sub)}}), 7)
}
