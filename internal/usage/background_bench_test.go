package usage

import (
	"bytes"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

// Isolate wire-format costs from accounting. This fixture is app-side JSON,
// not a measurement of a live tunnel, a named pipe or the service proxy.
func BenchmarkConnectionSnapshot(b *testing.B) {
	for _, n := range []int{100, 1000, 5000} {
		snap := coreapi.Connections{Connections: make([]coreapi.Connection, n)}
		for i := range snap.Connections {
			snap.Connections[i] = coreapi.Connection{
				ID:    "00000000-0000-0000-0000-" + strconv.FormatInt(100000000000+int64(i), 10),
				Start: time.Unix(1700000000, 0).UTC(), Upload: 1000, Download: 45000,
				Metadata: coreapi.ConnectionMetadata{Network: "tcp", Type: "Mixed", SourceIP: "192.168.1.2", SourcePort: "53431", DestinationIP: "198.18.1.2", DestinationPort: "443", Host: "site" + strconv.Itoa(i) + ".example.org", Process: "browser.exe", ProcessPath: `C:\Programs\Browser\browser.exe`, DNSMode: "fake-ip"},
				Chains:   []string{"Node", "Group"}, Rule: "DomainSuffix", RulePayload: "example.org",
			}
		}
		data, err := json.Marshal(snap)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("decode/"+strconv.Itoa(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var dst coreapi.Connections
				if err := json.NewDecoder(bytes.NewReader(data)).Decode(&dst); err != nil || len(dst.Connections) != n {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(data)), "bytes/frame")
		})
	}
}

func BenchmarkDirtyFlowEncoding(b *testing.B) {
	m := make(map[flowKey]Entry, maxFlows)
	for i := range maxFlows {
		k := flowKey{App: "browser.exe", Site: "site" + strconv.Itoa(i) + ".example.org", Node: "Node", Rule: "DomainSuffix,example.org", Policy: "Group", Country: "JP", Hour: int8(i % 24)}
		m[k] = Entry{Up: 1000, Down: 45000, Conns: 1}
	}
	b.ReportAllocs()
	var encoded []byte
	for b.Loop() {
		encoded = encodeFlows(m)
	}
	b.ReportMetric(float64(len(encoded)), "bytes/snapshot")
}
