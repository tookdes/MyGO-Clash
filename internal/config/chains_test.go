package config

import (
	"path/filepath"
	"testing"
)

func TestProxyChainSettingsRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = s.Patch([]byte(`{"proxyChains":[{"match":"legacy","through":"a","enabled":true},{"match":"^node$","through":"b","enabled":true,"profileUid":"p","replace":true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	s, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	r := s.Get().ProxyChains
	if len(r) != 2 || r[0].Replace || r[0].ProfileUID != "" || !r[1].Replace || r[1].ProfileUID != "p" || r[1].Match != "^node$" {
		t.Fatalf("%+v", r)
	}
}
