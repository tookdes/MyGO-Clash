package webrtc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/mygo-clash/mygo-clash/internal/secure"

	"golang.org/x/sys/windows/registry"
)

type browser struct {
	installed string // a key of the user or the machine that it is installed by
	policy    string
	name      string
}

var browsers = []browser{
	{`Software\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe`, `Software\Policies\Google\Chrome`, "WebRtcIPHandling"},
	{`Software\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe`, `Software\Policies\Microsoft\Edge`, "WebRtcLocalhostIpHandling"},
	{`Software\Microsoft\Windows\CurrentVersion\App Paths\brave.exe`, `Software\Policies\BraveSoftware\Brave`, "WebRtcIPHandling"},
	{`Software\Chromium`, `Software\Policies\Chromium`, "WebRtcIPHandling"},
}

func installed(key string) bool {
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		if k, err := registry.OpenKey(root, key, registry.QUERY_VALUE); err == nil {
			k.Close()
			return true
		}
	}
	return false
}

var policyMu sync.Mutex

func readPolicyState(state string) (map[string]string, error) {
	set := map[string]string{}
	b, err := os.ReadFile(state)
	if errors.Is(err, os.ErrNotExist) {
		return set, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, err
	}
	if set == nil {
		return nil, errors.New("invalid WebRTC policy state")
	}
	return set, nil
}

// policyValue is the one value in a browser's policy key we can own.
type policyValue interface {
	GetStringValue(string) (string, uint32, error)
	SetStringValue(string, string) error
	DeleteValue(string) error
}

func savePolicyState(path string, set map[string]string) error {
	data, err := json.Marshal(set)
	if err != nil {
		return err
	}
	return secure.WriteFileAtomic(path, data, 0o600)
}

// Journal an intended write before touching HKCU. During a transition the
// previous confirmed value and the pending one can both be ours. A crash
// on either side of SetStringValue must leave enough information to undo it.
func applyValue(k policyValue, b browser, h Handling, set map[string]string, save func() error) error {
	id := b.policy + `\` + b.name
	pending := "pending:" + id
	cur, _, err := k.GetStringValue(b.name)
	present := err == nil
	if !present && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	if present && ((cur != string(ProxiedOnly) && cur != string(PublicOnly)) || (cur != set[id] && cur != set[pending])) {
		// An administrator or the user changed it. Relinquish ownership.
		delete(set, id)
		delete(set, pending)
		return nil
	}
	delete(set, pending)
	if present {
		set[id] = cur
	} else {
		delete(set, id)
	}
	if h == Unset {
		if present {
			if err := k.DeleteValue(b.name); err != nil && !errors.Is(err, registry.ErrNotExist) {
				return err
			}
			delete(set, id)
		}
		return nil
	}
	if cur == string(h) {
		return nil
	}
	set[pending] = string(h)
	if err := save(); err != nil {
		delete(set, pending)
		return err
	}
	delete(set, pending)
	// Recheck ownership after the potentially slow disk write.
	now, _, readErr := k.GetStringValue(b.name)
	if readErr != nil && !errors.Is(readErr, registry.ErrNotExist) {
		return readErr
	}
	if (readErr == nil) != present || now != cur {
		delete(set, id)
		return nil
	}
	if err := k.SetStringValue(b.name, string(h)); err != nil {
		return err
	}
	set[id] = string(h)
	return nil
}

// Apply sets the policy of the installed browsers to h, or removes it for
// Unset. A value it did not set, by the user or an administrator, stays:
// state, a file, remembers what it set.
func Apply(h Handling, state string) error {
	policyMu.Lock()
	defer policyMu.Unlock()
	set, err := readPolicyState(state)
	if err != nil {
		return fmt.Errorf("reading WebRTC policy state: %w", err)
	}
	if h == Unset && len(set) == 0 {
		return nil
	}
	var errs []error
	for _, b := range browsers {
		id := b.policy + `\` + b.name
		_, ours := set[id]
		_, pending := set["pending:"+id]
		if !ours && !pending && (h == Unset || !installed(b.installed)) {
			continue // no keys for browsers that are not there
		}
		var k registry.Key
		var err error
		if h == Unset {
			k, err = registry.OpenKey(registry.CURRENT_USER, b.policy, registry.QUERY_VALUE|registry.SET_VALUE)
		} else {
			k, _, err = registry.CreateKey(registry.CURRENT_USER, b.policy, registry.QUERY_VALUE|registry.SET_VALUE)
		}
		if err != nil {
			if h == Unset && errors.Is(err, registry.ErrNotExist) {
				delete(set, id)
				delete(set, "pending:"+id)
			} else {
				errs = append(errs, fmt.Errorf("%s: %w", b.policy, err))
			}
			continue
		}
		if err := applyValue(k, b, h, set, func() error { return savePolicyState(state, set) }); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", b.policy, err))
		}
		k.Close()
	}
	if err := savePolicyState(state, set); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
