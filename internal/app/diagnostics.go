package app

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"time"

	"github.com/egoist/mygo"
	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/corehost"
	"github.com/mygo-clash/mygo-clash/internal/coremgr"
	"github.com/mygo-clash/mygo-clash/internal/diag"
	"github.com/mygo-clash/mygo-clash/internal/service"
)

// Record only typed facts at the point of failure. Never try to recover a
// cause by parsing arbitrary text from profiles, providers or subprocesses.
func (a *App) note(code diag.Code, err error, port, attempt int) {
	d := diag.Detail{Session: a.snapshot().Core.Session, IntentGen: a.reconcile.intent.Load(), TunEpoch: a.tunEpoch.Load(), Port: port, Attempt: attempt}
	var api *coreapi.APIError
	if errors.As(err, &api) && api.Status >= 100 && api.Status <= 599 {
		d.HTTPStatus = api.Status
	}
	a.timeline.Record(code, d, err)
}

func serviceCode(s ServiceState) diag.Code {
	switch {
	case !s.Supported:
		return diag.Unknown
	case s.Outdated:
		return diag.ServiceIncompatible
	case s.Error != "":
		return diag.ServiceFailed
	case !s.Installed:
		return diag.ServiceMissing
	default:
		return diag.ServiceReady
	}
}

func tunCode(err error) diag.Code {
	var loss tunLoss
	switch {
	case err == nil:
		return diag.TunRecovered
	case errors.Is(err, errTunDNS):
		return diag.TunDNSMissing
	case errors.As(err, &loss), errors.Is(err, errTunUnavailable):
		return diag.TunLost
	default:
		return diag.TunProbeFailed
	}
}

type diagnosticRuntime struct {
	Ready, Tun, SystemProxy, Privileged                   bool
	CoreStatus, Launcher, Mode                            string
	Service                                               diag.Code
	MixedPort, Restarts                                   int
	Session                                               uint64
	AppliedAt                                             time.Time `json:",omitzero"`
	ApplyPaused, CoreError, ConfigError, SystemProxyError bool
}

// Project, don't mask a copy: future AppState fields must opt in. In
// particular service versions and state strings can come from IPC peers.
func diagnosticState(s AppState) diagnosticRuntime {
	r := diagnosticRuntime{
		Ready: s.Ready, Tun: s.Tun, SystemProxy: s.SystemProxy, Privileged: s.Core.Privileged,
		Service: serviceCode(s.Service), MixedPort: s.MixedPort, Restarts: s.Core.Restarts,
		Session: s.Core.Session, AppliedAt: s.AppliedAt.UTC(), ApplyPaused: s.ApplyPaused,
		CoreError: s.Core.Error != "", ConfigError: s.ConfigError != "", SystemProxyError: s.SystemProxyError != "",
	}
	switch s.Core.Status {
	case coremgr.StatusStopped, coremgr.StatusStarting, coremgr.StatusRunning, coremgr.StatusError:
		r.CoreStatus = s.Core.Status
	}
	if s.Core.Mode == "service" || s.Core.Mode == "sidecar" {
		r.Launcher = s.Core.Mode
	}
	if validMode(s.Mode) {
		r.Mode = s.Mode
	}
	return r
}

type diagnosticReport struct {
	Version, Mihomo, MyGo, OS, Arch string
	ServiceRevision                 int
	Desired                         struct {
		Tun, SystemProxy, Guard, AllowLAN bool
		MixedPort                         int
	}
	Observed diagnosticRuntime
	Recovery struct {
		Available                       bool
		IntentGen                       uint64
		Phase                           string
		Scheduled                       int
		Failures, BindConflicts         int
		DelaySeconds, MixedDelaySeconds int
		ExpectedRoutes                  int
	}
	Ownership struct {
		Available, ProxyRestorePending, WebRTCRestorePending bool
		LastLinuxLeaseSweep                                  string
	}
	RecentLogCounts struct{ Total, Warnings, Errors int }
	Timeline        []diag.Event
}

// No probes or blocking on a stalled network transaction. An unavailable
// section is unknown, not a claim of zero retries or successful restoration.
func (a *App) diagnosticReport() diagnosticReport {
	s, st := a.snapshot(), a.settings.Get()
	r := diagnosticReport{Version: Version, Mihomo: corehost.MihomoVersion(), MyGo: mygo.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, ServiceRevision: service.Revision, Observed: diagnosticState(s)}
	r.Desired.Tun, r.Desired.SystemProxy, r.Desired.Guard = st.Tun.Enabled, st.SystemProxy.Enabled, st.SystemProxy.Guard
	r.Desired.AllowLAN, r.Desired.MixedPort = st.Clash.AllowLAN, st.Clash.MixedPort
	if a.applyMu.TryLock() {
		f := a.runtimeFence()
		s = a.snapshot()
		r.Observed = diagnosticState(s)
		r.Recovery.Available = true
		r.Recovery.IntentGen = f.intent
		r.Recovery.Phase = a.runtimePolicyLocked(s, f.client, st.Tun.Enabled).phase
		a.reconcile.mu.Lock()
		for _, job := range a.reconcile.jobs {
			if job != nil {
				r.Recovery.Scheduled++
			}
		}
		a.reconcile.mu.Unlock()
		p := a.applyRetry
		if p == nil {
			p = a.pausedProbe
		}
		if p != nil {
			r.Recovery.Failures, r.Recovery.BindConflicts = p.failures, p.conflicts
			r.Recovery.DelaySeconds = int(p.delay / time.Second)
		}
		if a.mixedRetry != nil {
			r.Recovery.MixedDelaySeconds = int(a.mixedRetry.delay / time.Second)
		}
		if a.tunState != nil {
			r.Recovery.ExpectedRoutes = len(a.tunState.Routes)
		}
		a.applyMu.Unlock()
	}
	if a.sysproxyMu.TryLock() {
		r.Ownership.Available = true
		r.Ownership.ProxyRestorePending, r.Ownership.WebRTCRestorePending = a.proxyPending, a.policyPending
		a.sysproxyMu.Unlock()
	}
	r.Ownership.LastLinuxLeaseSweep = "unknown"
	if runtime.GOOS == "linux" && s.Service.Usable() {
		r.Ownership.LastLinuxLeaseSweep = "complete"
		if s.Service.NetLeasePending {
			r.Ownership.LastLinuxLeaseSweep = "pending"
		}
	}
	// Free-form logs may contain arbitrary credentials in any language. Never
	// send their contents (or even unrecognized level strings) to clipboard/ctl.
	if a.logs != nil {
		logs := a.logs.recent()
		for _, entry := range logs[max(0, len(logs)-60):] {
			r.RecentLogCounts.Total++
			switch entry.Type {
			case "warning", "warn":
				r.RecentLogCounts.Warnings++
			case "error", "fatal":
				r.RecentLogCounts.Errors++
			}
		}
	}
	r.Timeline = a.timeline.Snapshot()
	return r
}

func ctlDiagnostics(ctx context.Context, a *App, _ json.RawMessage) (any, error) {
	if err := a.waitReady(ctx); err != nil {
		return nil, err
	}
	return a.diagnosticReport(), nil
}
