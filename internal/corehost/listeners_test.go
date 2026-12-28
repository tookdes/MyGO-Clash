package corehost

import (
	"testing"

	"github.com/metacubex/mihomo/config"
)

func TestMeshStartsAfterRequestedListeners(t *testing.T) {
	g := new(config.General)
	g.MixedPort = 7897
	g.Tun.Enable = true
	if !mixedReady(g, 7897) || mixedReady(g, 0) || mixedReady(g, 7898) {
		t.Fatal("mixed listener eligibility must not depend on TUN")
	}
	if listenersReady(g, 7897, false) || listenersReady(g, 0, true) || listenersReady(g, 7898, true) {
		t.Fatal("started a second tunnel before Clash listeners were ready")
	}
	if !listenersReady(g, 7897, true) {
		t.Fatal("both listeners are ready")
	}
	g.Tun.Enable = false
	if !listenersReady(g, 7897, false) {
		t.Fatal("EasyTier must not require or enable Clash TUN")
	}
}
