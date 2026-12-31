package app

import "testing"

func TestStableUpdatesNeverInstallPreviews(t *testing.T) {
	for _, tc := range []struct {
		current, offered string
		ok               bool
	}{
		{"1.2.5", "1.2.6-test.3", false}, {"1.2.5", "1.2.6", true}, {"1.2.5", "1.2.4", false},
		{"1.2.5-test.6", "1.2.5", true}, {"1.2.5-test.6", "1.2.5-test.7", true},
		{"1.2.5-beta.1", "1.2.6-test.1", false}, {"1.2.5", "bad", false},
	} {
		if eligibleUpdate(tc.current, tc.offered) != tc.ok {
			t.Error(tc)
		}
	}
}

func TestServiceBehind(t *testing.T) {
	for version, behind := range map[string]bool{
		"1.2.4": true, "1.2.5-test.6": true, "1.2.5": false, "v1.2.5+local": false,
		"1.2.6": false, "1.3.0-test.1": false, "dev": false, "": false,
	} {
		if serviceBehind(version, "1.2.5") != behind {
			t.Errorf("incorrect upgrade decision for %s", version)
		}
	}
}
