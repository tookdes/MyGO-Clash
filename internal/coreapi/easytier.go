package coreapi

// EasyTierConfig is passed to the core in memory only.
type EasyTierConfig struct {
	Enabled       bool              `json:"enabled"`
	// External selects the external-core backend: the official
	// easytier-core process, instead of the embedded WASM host.
	External   bool              `json:"external"`
	ID         string            `json:"id"`
	ProxyName  string            `json:"proxyName"`
	NetworkName   string            `json:"networkName"`
	NetworkSecret string            `json:"networkSecret,omitempty"`
	Hostname      string            `json:"hostname,omitempty"`
	IPv4          string            `json:"ipv4,omitempty"`
	ConfigServer  string            `json:"configServer,omitempty"`
	ControlVia    string            `json:"controlVia,omitempty"`
	TLDDNSZone    string            `json:"tldDNSZone,omitempty"`
	DHCP          bool              `json:"dhcp"`
	NativeTUN     bool              `json:"nativeTun,omitempty"`
	LatencyFirst  bool              `json:"latencyFirst"`
	EnableKCP     bool              `json:"enableKCP"`
	EnableQUIC    bool              `json:"enableQUIC"`
	Encryption    *bool             `json:"encryption,omitempty"`
	PrivateMode   *bool             `json:"privateMode,omitempty"`
	MTU           int               `json:"mtu,omitempty"`
	// ConfigTOML carries the official easytier-core configuration, verbatim,
	// for the external-core mode; it is written to disk and passed to the
	// easytier-core process, so no field is lost or re-interpreted.
	ConfigTOML string `json:"configToml,omitempty"`
	// RPCPortal overrides the core's RPC portal; empty uses 127.0.0.1:15888.
	RPCPortal  string            `json:"rpcPortal,omitempty"`
	Peers      []string          `json:"peers,omitempty"`
	ProxyNetworks []string          `json:"proxyNetworks,omitempty"`
	ExitNodes     []string          `json:"exitNodes,omitempty"`
	Forwards      []EasyTierForward `json:"forwards,omitempty"`
}

// EasyTierForward bridges a loopback port and an overlay port. Inbound
// rules expose only an explicitly selected loopback service to the mesh.
type EasyTierForward struct {
	Inbound    bool   `json:"inbound"`
	Protocol   string `json:"protocol"`
	ListenPort uint16 `json:"listenPort"`
	Target     string `json:"target"` // IPv4:port
}

type EasyTierStatus struct {
	Source       string         `json:"source"`
	BackendState string         `json:"backendState"`
	Error        string         `json:"error,omitempty"`
	IPv4         string         `json:"ipv4,omitempty"`
	Hostname     string         `json:"hostname,omitempty"`
	Interface    string         `json:"interface,omitempty"`
	Routes       []string       `json:"routes"`
	Peers        []EasyTierPeer `json:"peers"`
}

type EasyTierPeer struct {
	ID        uint32   `json:"id"`
	Hostname  string   `json:"hostname"`
	IPv4      string   `json:"ipv4"`
	Direct    bool     `json:"direct"`
	LatencyMS int      `json:"latencyMs"`
	RxBytes   uint64   `json:"rxBytes"`
	TxBytes   uint64   `json:"txBytes"`
	Routes    []string `json:"routes,omitempty"`
}
