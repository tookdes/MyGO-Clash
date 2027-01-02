// Package diag records bounded runtime evidence. Neither errors nor caller-
// supplied strings are stored: even in-memory events are safe to export.
package diag

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"
	"time"
)

type Code uint8

const (
	Unknown Code = iota
	Wake
	ServiceMissing
	ServiceIncompatible
	ServiceFailed
	ServiceReady
	CoreExit
	CoreReady
	ApplyRetry
	ApplyConflict
	ApplyPaused
	ApplyCommitted
	ApplyRollback
	MixedOffline
	MixedRecovered
	TunLost
	TunProbeFailed
	TunDNSMissing
	TunReopen
	TunRecovered
	ProxyRepair
	ProxyContention
	ProxyFailed
	LeasePartial
	StatsProtected
	ApplyUnknown
	ApplyRefused
	ApplyPartial
)

var labels = [...]string{
	Unknown: "UNKNOWN", Wake: "OS_WAKE",
	ServiceMissing: "SVC_NOT_INSTALLED", ServiceIncompatible: "SVC_INCOMPATIBLE",
	ServiceFailed: "SVC_PROBE_FAILED", ServiceReady: "SVC_READY",
	CoreExit: "CORE_EXIT_UNEXPECTED", CoreReady: "CORE_READY",
	ApplyRetry: "APPLY_RETRY", ApplyConflict: "APPLY_PORT_CONFLICT",
	ApplyPaused: "APPLY_BUDGET_PAUSED", ApplyCommitted: "APPLY_COMMITTED",
	ApplyRollback: "APPLY_ROLLBACK_OK", MixedOffline: "MIXED_OFFLINE",
	MixedRecovered: "MIXED_RECOVERED", TunLost: "TUN_KERNEL_MISMATCH",
	TunProbeFailed: "TUN_PROBE_FAILED", TunDNSMissing: "TUN_DNS_MISSING",
	TunReopen: "TUN_REOPEN", TunRecovered: "TUN_RECOVERED",
	ProxyRepair: "SYSPROXY_RESTORED", ProxyContention: "SYSPROXY_CONTENTION",
	ProxyFailed: "SYSPROXY_REPAIR_FAILED", LeasePartial: "NETLEASE_CLEANUP_PARTIAL",
	StatsProtected: "SYNC_STATS_LOAD_PROTECTED",
	ApplyUnknown:   "APPLY_OUTCOME_UNKNOWN", ApplyRefused: "APPLY_REJECTED",
	ApplyPartial: "APPLY_COMMITTED_DEGRADED",
}

func (c Code) MarshalText() ([]byte, error) {
	if int(c) >= len(labels) || labels[c] == "" {
		c = Unknown
	}
	return []byte(labels[c]), nil
}

// Detail is deliberately closed: no arbitrary metadata, payloads or paths.
type Detail struct {
	Session    uint64 `json:"session,omitempty"`
	IntentGen  uint64 `json:"intentGen,omitempty"`
	TunEpoch   uint64 `json:"tunEpoch,omitempty"`
	Attempt    int    `json:"attempt,omitempty"`
	Port       int    `json:"port,omitempty"`
	HTTPStatus int    `json:"httpStatus,omitempty"`
}

type Event struct {
	At    time.Time `json:"at"`
	Code  Code      `json:"code"`
	Errno string    `json:"errno,omitempty"`
	Detail
}

func errno(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, syscall.EADDRINUSE):
		return "EADDRINUSE"
	case errors.Is(err, os.ErrPermission):
		return "EACCES"
	case errors.Is(err, os.ErrNotExist):
		return "ENOENT"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT):
		return "ETIMEDOUT"
	case errors.Is(err, context.Canceled):
		return "CANCELED"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "ECONNREFUSED"
	}
	return platformErrno(err)
}

const Capacity = 64

type Timeline struct {
	mu         sync.Mutex
	events     [Capacity]Event
	next, size int
}

func (t *Timeline) Record(code Code, detail Detail, err error) {
	e := Event{Code: code, Detail: detail, Errno: errno(err)}
	t.mu.Lock()
	defer t.mu.Unlock()
	e.At = time.Now().UTC()
	t.events[t.next] = e
	t.next = (t.next + 1) % Capacity
	t.size = min(t.size+1, Capacity)
}

func (t *Timeline) Snapshot() []Event {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Event, t.size)
	for i := range out {
		out[i] = t.events[(t.next+Capacity-t.size+i)%Capacity]
	}
	return out
}
