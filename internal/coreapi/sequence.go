package coreapi

// Sequence is scoped to one profile and one select group. Order is an allowlist,
// not a preference to apply before falling back to the rest of the group.
type Sequence struct {
	ProfileUID    string   `json:"profileUid"`
	Group         string   `json:"group"`
	Order         []string `json:"order"`
	Enabled       bool     `json:"enabled"`
	CloseOnSwitch bool     `json:"closeOnSwitch"`
	TestURL       string   `json:"testUrl"`
	IntervalSec   int      `json:"intervalSec"`
	TimeoutMs     int      `json:"timeoutMs"`
	MaxFailures   int      `json:"maxFailures"`
	RecoverHits   int      `json:"recoverHits"`
}

type SequenceStatus struct {
	Group   string               `json:"group"`
	Current string               `json:"current"`
	Reason  string               `json:"reason"`
	Nodes   []SequenceNodeStatus `json:"nodes"`
}

type SequenceNodeStatus struct {
	Name     string `json:"name"`
	Present  bool   `json:"present"`
	Healthy  bool   `json:"healthy"`
	DelayMs  int    `json:"delayMs"`
	Failures int    `json:"failures"`
	Hits     int    `json:"hits"`
}
