package corehost

import "testing"

func TestCustomGeoNeverFallsBackToAnotherDatabase(t *testing.T) {
	f := databases[0]
	const src = "https://example.invalid/private-asn.mmdb"
	urls, custom := geoSources(f, src)
	if !custom || len(urls) != 1 || urls[0] != src {
		t.Fatalf("custom source replaced: %v", urls)
	}
	for _, base := range geoMirrors {
		urls, custom = geoSources(f, base+f.name)
		if custom || len(urls) != len(geoMirrors) || urls[0] != base+f.name {
			t.Fatal("unexpected mirrors", urls)
		}
	}
}
