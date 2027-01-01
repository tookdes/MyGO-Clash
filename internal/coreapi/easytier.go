package coreapi

import (
	"context"
	"net/http"
	"net/netip"
)

const PathEasyTierDNS = "/mygo/easytier/dns"

// EasyTierDNS is an immutable, route-filtered snapshot for the core resolver.
// Revision is monotonic within the GUI session identified by Name.
type EasyTierDNS struct {
	Name     string                `json:"name"`
	Revision uint64                `json:"revision"`
	Hosts    map[string]netip.Addr `json:"hosts,omitempty"`
	// No trustworthy system peer table yet. Do not give a cacheable
	// negative answer or consult a different resolver for private names.
	Unavailable bool `json:"unavailable,omitempty"`
}

func (c *Client) UpdateEasyTierDNS(ctx context.Context, snapshot *EasyTierDNS) error {
	return c.do(ctx, http.MethodPost, PathEasyTierDNS, nil, snapshot, nil)
}

// EasyTierConfig is passed to the core in memory only.
type EasyTierConfig struct {
	DNS      *EasyTierDNS `json:"dns,omitempty"`
	Enabled  bool         `json:"enabled"`
	External bool         `json:"external"`
	ID       string       `json:"id"`
	// ConfigTOML carries the official easytier-core configuration verbatim.
	// Its private startup file is removed once the instance answers over RPC.
	ConfigTOML string `json:"configToml,omitempty"`
	// RPCPortal overrides the core's RPC portal; empty uses 127.0.0.1:15888.
	RPCPortal string `json:"rpcPortal,omitempty"`
}

type EasyTierStatus struct {
	Source       string         `json:"source"`
	BackendState string         `json:"backendState"`
	Error        string         `json:"error,omitempty"`
	IPv4         string         `json:"ipv4,omitempty"`
	NativePrefix string         `json:"nativePrefix,omitempty"`
	Hostname     string         `json:"hostname,omitempty"`
	Interface    string         `json:"interface,omitempty"`
	Routes       []string       `json:"routes"`
	Peers        []EasyTierPeer `json:"peers"`
}

type EasyTierPeer struct {
	ID           uint32   `json:"id"`
	Hostname     string   `json:"hostname"`
	IPv4         string   `json:"ipv4"`
	Direct       bool     `json:"direct"`
	LinkUnknown  bool     `json:"linkUnknown,omitempty"`
	LatencyMS    int      `json:"latencyMs"`
	LatencySubMS bool     `json:"latencySubMs,omitempty"`
	RxBytes      uint64   `json:"rxBytes"`
	TxBytes      uint64   `json:"txBytes"`
	Routes       []string `json:"routes,omitempty"`
}
