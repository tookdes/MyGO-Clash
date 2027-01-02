// Package service is the app's privileged helper. TUN needs privileges the
// app does not have (root on macOS and Linux, Administrator on Windows), so
// the user installs the service once, and it runs the core for them.
//
// Security:
//
//   - The service runs a copy of the app's executable that it installed
//     where only root can write, never the app's own executable, which the
//     user could replace.
//   - Its socket accepts only the user who installed it (checked with the
//     socket's peer credentials, or the named pipe's security descriptor
//     on Windows) and root.
//   - It updates itself without the administrator only to a newer
//     version from an archive signed with the app's update key, which it
//     checks itself (see stage); whoever hands it the archive is not
//     trusted.
//   - The core it runs has a home and a socket of its own, which only root
//     can reach; the app talks to the core through the service, which
//     forwards its requests after checking who sends them.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
	"github.com/mygo-clash/mygo-clash/internal/service/netlease"
)

// Routes of the service's own API; every other path goes to the core.
const (
	PathStatus    = "/__service/status"
	PathCoreStart = "/__service/core/start-owned"
	PathCoreStop  = "/__service/core/stop-owned"
)

// Revision is the version of what the app and the service say to each
// other. The service must be of the app's revision to run its core; the
// app's own version may run ahead of it, which only leaves an older core
// in the service until the user updates it. Raise it when that talk, or
// what the service does for the app, changes.
// Revision 2 requires feature negotiation, verified Geo initialization and
// fail-closed routing. A v1 service silently ignores ordered selections.
// Revision 3 runs the external EasyTier core (the easytier-core subprocess)
// and forwards its logs; a v2 service has no such backend and treats an
// external request as the embedded one, failing with a placeholder error.
// Revision 4 fixes the EasyTier status parsing (direct-vs-relay from the
// CLI's tunnel_proto and p2p cost) that runs inside the core; a v3 service
// still reports every peer as relayed.
// Revision 5 scopes status to the managed EasyTier instance, fixes shutdown
// and removes plaintext runtime configs. An older service cannot do this.
// Revision 6 supervises EasyTier across host crashes, reports the native
// subnet and preserves sequence routing on reload.
// Revision 7 verifies Windows EasyTier thread startup and installs SCM
// recovery actions. An older service cannot acquire them from a GUI update.
// Revision 8 reports a core as running until Wait confirms exit and refuses
// replacement or self-update while the previous process is still alive.
// Revision 9 binds updates to the fork's own key, reports the key to the
// app, and accepts rule edits only against the displayed configuration.
// Revision 10 binds each launch to the authenticated IPC peer's lifetime.
// A distinct Start route prevents a downgraded helper from interpreting a
// conditional launch as an unconditional replacement.
// Revision 11 pins the launch owner at connection time and distinguishes
// an unavailable EasyTier system resolver from an authoritative negative.
// Revision 12 distinguishes failed DNS self-checks from bind conflicts
// and backs off independent DNS and controller repairs.
// Revision 13 keeps DNS repair bound to its committed resolver even
// after a failed publication, and samples both sockets during backoff.
// Revision 14 on Linux requires crash recovery of service policy rules.
// Revision 15 adds socket-owned redirect tables, firewalld recovery and
// per-link resolver ownership. Windows and macOS revision 14 require
// exclusive Wintun and utun identity checks before configuring a device.
// Revision 16 on Linux and 15 on Windows/macOS require the embedded core
// with one-shot apply gates and queryable pre-commit rejections.
const Revision = netlease.ServiceRevision

// Status describes the service.
type Status struct {
	Version  string `json:"version"`
	Revision int    `json:"revision"`
	// Updates reports that the service updates itself (see Client.Update).
	Updates         bool      `json:"updates"`
	UpdateKey       string    `json:"updateKey,omitempty"` // public key only
	Name            string    `json:"name"`
	PID             int       `json:"pid"`
	StartedAt       time.Time `json:"startedAt"`
	CoreRunning     bool      `json:"coreRunning"`
	CorePID         int       `json:"corePid,omitempty"`
	CoreID          string    `json:"coreId,omitempty"` // fingerprint of this launch, not the request nonce
	CoreError       string    `json:"coreError,omitempty"`
	NetLeasePending bool      `json:"netLeasePending,omitempty"` // last Linux lifecycle sweep could not confirm cleanup
	Home            string    `json:"home"`
}

// StartRequest starts the core.
type StartRequest struct {
	LogLevel string `json:"logLevel,omitempty"`
	Nonce    string `json:"nonce,omitempty"`
	// Only this exact observed generation can be reclaimed, and only after
	// the helper independently confirms the previous GUI has exited.
	PreviousID string `json:"previousId,omitempty"`
}

// CoreID lets the caller recognize its launch without publishing a nonce
// that another start request could copy from Status.
func (r StartRequest) CoreID() string {
	if r.Nonce == "" {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(r.Nonce)))
}

// Client talks to the service.
type Client struct {
	Addr string
	hc   *http.Client
}

// NewClient returns a client of the service of the app named slug.
func NewClient(slug string) *Client {
	addr := Layout(slug).Socket
	return &Client{
		Addr: addr,
		hc: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{IdleConnTimeout: 15 * time.Second, MaxIdleConns: 2, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return coreapi.Dial(ctx, addr)
			}},
		},
	}
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		rd = bytesReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://service"+path, rd)
	if err != nil {
		return err
	}
	return c.send(c.hc, req, out)
}

func (c *Client) send(hc *http.Client, req *http.Request, out any) error {
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var eb coreapi.ErrorBody
		_ = json.NewDecoder(resp.Body).Decode(&eb)
		if eb.Message == "" {
			eb.Message = resp.Status
		}
		return &coreapi.APIError{Status: resp.StatusCode, Message: eb.Message}
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return nil
}

// Status returns the service's status; an error means it is not installed,
// not running or not ours to use.
func (c *Client) Status(ctx context.Context) (Status, error) {
	var s Status
	err := c.do(ctx, http.MethodGet, PathStatus, nil, &s)
	return s, err
}

// StartCore starts the core without displacing another active GUI.
func (c *Client) StartCore(ctx context.Context, req StartRequest) (Status, error) {
	var s Status
	if req.Nonce == "" {
		return s, errors.New("missing launch identity")
	}
	st, err := c.Status(ctx)
	if err != nil {
		return s, err
	}
	if st.Revision != Revision || st.UpdateKey != UpdateKey || st.Updates != (UpdateKey != "") {
		return s, errors.New("incompatible service revision or update channel")
	}
	if st.CoreRunning != (st.CorePID > 0) || st.CoreRunning != (st.CoreID != "") || st.CorePID < 0 {
		return s, errors.New("inconsistent service core identity")
	}
	req.PreviousID = st.CoreID
	err = c.do(ctx, http.MethodPost, PathCoreStart, req, &s)
	return s, err
}

// StopCoreInstance guards against PID reuse between Status and Stop.
func (c *Client) StopCoreInstance(ctx context.Context, pid int, id string) error {
	if pid <= 0 || id == "" {
		return errors.New("missing core PID or launch identity")
	}
	// Do not issue a late Stop to a helper that predates launch IDs.
	st, err := c.Status(ctx)
	if err != nil {
		return err
	}
	if st.Revision != Revision || st.UpdateKey != UpdateKey || st.Updates != (UpdateKey != "") {
		return errors.New("incompatible service revision or update channel")
	}
	if !st.CoreRunning || st.CorePID != pid || st.CoreID != id {
		return nil
	}
	path := fmt.Sprintf("%s?pid=%d&coreId=%s", PathCoreStop, pid, url.QueryEscape(id))
	return c.do(ctx, http.MethodPost, path, nil, nil)
}

// ErrNotInstalled means no service was found. An unavailable IPC endpoint
// alone is not sufficient evidence: the service may still be starting.
var ErrNotInstalled = errors.New("the service is not installed")

// Check reports the service's status, or why it cannot be used.
func Check(ctx context.Context, slug string) (Status, error) {
	client := NewClient(slug)
	defer client.hc.CloseIdleConnections()
	s, err := checkStatus(ctx, slug, client.Status)
	var ae *coreapi.APIError
	if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
		return s, fmt.Errorf("the service belongs to another user: %s", ae.Message)
	}
	return s, err
}

// Only a missing socket AND a missing launchd/systemd unit establish
// absence. Keep timeouts, explicit API rejections and permission errors.
func checkServiceSocket(ctx context.Context, unit string, probe statusProbe) (Status, error) {
	s, err := probe.attempt(ctx)
	if ctx.Err() != nil {
		return s, ctx.Err()
	}
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Lstat(unit); errors.Is(statErr, os.ErrNotExist) {
			return s, ErrNotInstalled
		}
	}
	return s, err
}

type statusProbe func(context.Context) (Status, error)

func (probe statusProbe) attempt(ctx context.Context) (Status, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return probe(ctx)
}
