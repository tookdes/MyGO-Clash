// Package netlease fences TUN policy, redirect and firewalld resources.
// No priority range, interface name or routing table implies ownership.
package netlease

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/mygo-clash/mygo-clash/internal/secure"
)

// The protocol is chosen from unused values for this family/priority. Linux
// matches it on RTM_DELRULE. It is a discriminator, not proof of ownership:
// we also require the acknowledged creation and the complete selector digest.
type slot struct {
	Family   uint8
	Priority uint32
	Protocol uint8
}

type identity struct {
	Slot slot
	Hash [32]byte
}

type rule struct {
	identity
	data []byte // only from the live kernel or a freshly constructed request
}

type journal struct {
	Version int
	Scope   string // boot + network namespace
	PID     int    // diagnostic only: a kernel-held lock fences live owners
	Owned   []identity
	Pending *identity `json:",omitempty"`
}

const (
	firstTag = 192
	lastTag  = 251
	maxRules = 4096
	maxBytes = 2 << 20
)

type kernel interface {
	list() ([]rule, error)
	add(rule) error
	remove(rule) error
}

type lease struct {
	path, scope string
	kernel      kernel
}

func (l lease) save(j journal) error {
	if len(j.Owned) == 0 && j.Pending == nil {
		err := os.Remove(l.path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if len(data) > maxBytes {
		return errors.New("netlease: journal too large")
	}
	return secure.WriteFileAtomic(l.path, data, 0600)
}

func (l lease) load() (journal, error) {
	var j journal
	f, err := openJournal(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return j, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return j, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if len(data) > maxBytes || d.Decode(&j) != nil || d.Decode(new(any)) != io.EOF ||
		j.Version != 1 || j.Scope != l.scope || j.PID <= 0 || len(j.Owned) > maxRules || (len(j.Owned) == 0 && j.Pending == nil) {
		return j, errors.New("netlease: invalid or foreign journal")
	}
	seen := make(map[slot]bool)
	check := func(id identity) bool {
		s := id.Slot
		// The persisted family is a Linux AF_INET or AF_INET6, including
		// when validating a journal in the cross-platform test suite.
		if (s.Family != 2 && s.Family != 10) || s.Priority == 0 || s.Protocol < firstTag || s.Protocol > lastTag || seen[s] || id.Hash == [32]byte{} {
			return false
		}
		seen[s] = true
		return true
	}
	for _, id := range j.Owned {
		if !check(id) {
			return j, errors.New("netlease: invalid rule identity")
		}
	}
	if j.Pending != nil && !check(*j.Pending) {
		return j, errors.New("netlease: invalid pending identity")
	}
	return j, nil
}

func bySlot(rules []rule) map[slot][]rule {
	m := make(map[slot][]rule, len(rules))
	for _, r := range rules {
		m[r.Slot] = append(m[r.Slot], r)
	}
	return m
}

// Never replay delete payloads from disk. Ambiguous matches, interrupted
// dumps and missing ACKs must not turn into permission to delete a rule.
func (l lease) sweep() error {
	j, err := l.load()
	if err != nil || j.Version == 0 {
		return err
	}
	current, err := l.kernel.list()
	if err != nil {
		return err
	}
	before := bySlot(current)
	var removeErr error
	for _, id := range j.Owned {
		if rows := before[id.Slot]; len(rows) == 1 && rows[0].identity == id {
			if err := l.kernel.remove(rows[0]); err != nil && removeErr == nil {
				removeErr = err
			}
		}
	}
	current, err = l.kernel.list()
	if err != nil {
		return errors.Join(removeErr, err) // retain the original journal
	}
	after := bySlot(current)
	left := j.Owned[:0]
	for _, id := range j.Owned {
		if len(after[id.Slot]) != 0 {
			left = append(left, id)
		}
	}
	j.Owned = left
	if j.Pending != nil && len(after[j.Pending.Slot]) == 0 {
		j.Pending = nil
	}
	if err := l.save(j); err != nil {
		return errors.Join(removeErr, err)
	}
	if len(left) != 0 || j.Pending != nil {
		return errors.Join(removeErr, fmt.Errorf("netlease: %d unresolved rules, unconfirmed write=%t", len(left), j.Pending != nil))
	}
	return nil // a concurrent removal can make a failed delete harmless
}

// install runs with the same exclusive lock as sweep. Publish intent before
// each mutation. A crash before an ACK can leave a pending record; never infer
// that we own it merely because a matching rule now exists.
func (l lease) install(plan []rule) error {
	if len(plan) == 0 || len(plan) > maxRules {
		return errors.New("netlease: invalid rule count")
	}
	j := journal{Version: 1, Scope: l.scope, PID: os.Getpid()}
	for _, r := range plan {
		j.Pending = &r.identity
		if err := l.save(j); err != nil {
			return err
		}
		if err := l.kernel.add(r); err != nil {
			if errors.Is(err, os.ErrExist) {
				// A definitive refusal is not an unknown commit.
				j.Pending = nil
				return errors.Join(err, l.save(j))
			}
			return err
		}
		j.Owned = append(j.Owned, r.identity)
		j.Pending = nil
	}
	if err := l.save(j); err != nil {
		return err
	}
	rows, err := l.kernel.list()
	if err != nil {
		return err
	}
	actual := bySlot(rows)
	for _, id := range j.Owned {
		if matches := actual[id.Slot]; len(matches) != 1 || matches[0].identity != id {
			return fmt.Errorf("netlease: kernel did not confirm rule family=%d priority=%d matches=%d", id.Slot.Family, id.Slot.Priority, len(matches))
		}
	}
	return nil
}
