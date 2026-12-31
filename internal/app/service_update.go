package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"golang.org/x/mod/semver"

	"github.com/mygo-clash/mygo-clash/internal/service"
)

// An unknown version, a newer helper or a build metadata change is not
// evidence that an automatic upgrade can succeed.
func serviceBehind(installed, app string) bool {
	v := "v" + strings.TrimPrefix(installed, "v")
	target := "v" + strings.TrimPrefix(app, "v")
	return semver.IsValid(v) && semver.IsValid(target) && semver.Compare(v, target) < 0
}

// updateServiceQuietly brings a service of an older version up to the
// app's, without asking for an administrator, once a launch: it downloads
// the app's own signed archive of its version and hands it to the service,
// which checks the signature itself (see service.Client.Update). The core
// in the service stops for the few seconds the service takes to restart.
// When it fails, the service stays as it is, and the settings still offer
// to update it with an administrator.
func (a *App) updateServiceQuietly(svc ServiceState) {
	if mygo.IsDev() || strings.Contains(Version, "-test.") || !svc.Installed || svc.Error != "" || !serviceBehind(svc.Version, Version) {
		return
	}
	if !a.serviceUpdate.CompareAndSwap(false, true) {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(a.ctx, 15*time.Minute)
		defer cancel()
		a.svcUpdating.Store(true)
		defer func() {
			a.svcUpdating.Store(false)
			if a.ctx.Err() == nil {
				a.checkService(a.ctx)
			}
		}()
		a.checkService(ctx)
		if err := a.updateService(ctx); err != nil {
			log.Printf("service: updating to %s: %v", Version, err)
		}
	}()
}

// GitHub release assets are single path components. A manifest may come
// through a mirror, but it cannot redirect the initial request to another
// repository or a local URL. The service still verifies the archive.
func releaseAsset(base, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !strings.HasPrefix(raw, base) || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	name, err := url.PathUnescape(strings.TrimPrefix(raw, base))
	return err == nil && name != "" && name != "." && name != ".." && !strings.ContainsAny(name, `/\`)
}

func (a *App) updateService(ctx context.Context) error {
	client := service.NewClient(a.slug)
	st, err := client.Status(ctx)
	if err != nil {
		return err
	}
	if !st.Updates || service.UpdateKey == "" || st.UpdateKey != service.UpdateKey {
		return fmt.Errorf("the service of version %s requires an administrator to change update channel", st.Version)
	}

	// The manifest of this version's release, which the app's updates
	// read the latest of.
	base := ReleasesURL + "/download/v" + Version + "/"
	var m struct {
		Version   string `json:"version"`
		URL       string `json:"url"`
		Size      int64  `json:"size"`
		Signature string `json:"signature"`
	}
	if err := getJSON(ctx, base+"update-"+runtime.GOOS+"-"+runtime.GOARCH+".json", &m); err != nil {
		return err
	}
	if m.Version != Version || !releaseAsset(base, m.URL) || m.Signature == "" || m.Size <= 0 || m.Size > 1<<30 {
		return errors.New("the release has no update of this version")
	}
	body, err := get(ctx, m.URL)
	if err != nil {
		return err
	}
	defer body.Close()
	if err := client.Update(ctx, Version, m.Signature, io.LimitReader(body, m.Size)); err != nil {
		return err
	}

	// Do not hold the launch lane during the download. From the first stop
	// until the new service is ready, no other launch may use the old one.
	a.startMu.Lock()
	defer a.startMu.Unlock()
	if a.ctx.Err() != nil || ctx.Err() != nil {
		return context.Canceled
	}
	inService := a.core.State().Mode == "service"
	if inService {
		a.core.Stop(ctx)
	}
	if err := client.ApplyUpdate(ctx); err != nil {
		if inService {
			a.startCoreLocked(a.ctx)
		}
		return err
	}
	deadline := time.Now().Add(30 * time.Second)
	updated := false
	for time.Now().Before(deadline) && ctx.Err() == nil {
		time.Sleep(500 * time.Millisecond)
		if s := a.checkService(ctx); s.Usable() && s.Version == Version {
			updated = true
			break
		}
	}
	// The core moves back to the service, or to it from the app, where an
	// outdated service had left it.
	if a.settings.Get().CoreMode != "sidecar" {
		a.startCoreLocked(a.ctx)
	}
	if !updated {
		return errors.New("could not confirm updated service version and channel")
	}
	log.Printf("service: updated to %s", Version)
	return nil
}

func get(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// The default client goes to GitHub through the core, directly or
	// through the mirror (see githubTransport).
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp.Body, nil
}

func getJSON(ctx context.Context, url string, v any) error {
	body, err := get(ctx, url)
	if err != nil {
		return err
	}
	defer body.Close()
	return json.NewDecoder(io.LimitReader(body, 1<<20)).Decode(v)
}
