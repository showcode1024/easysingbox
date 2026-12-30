// Package model defines typed wire and persisted contracts shared across
// singbox-plus packages (and cmd/center-panel in Phase 3).
package model

// ProtocolVersion is the center <-> agent HTTP protocol version.
const ProtocolVersion = 2

// InboundInfo describes a center-managed inbound endpoint advertised by a node.
type InboundInfo struct {
	Type           string `json:"type"`
	Name           string `json:"name"`
	Tag            string `json:"tag"`
	Port           int    `json:"port"`
	Server         string `json:"server,omitempty"`
	SNI            string `json:"sni,omitempty"`
	Failover       string `json:"failover,omitempty"`
	PublicKey      string `json:"public_key,omitempty"`
	ShortID        string `json:"short_id,omitempty"`
	TUICPass       string `json:"tuic_pass,omitempty"`
	SkipCertVerify bool   `json:"skip_cert_verify,omitempty"`
	Method         string `json:"method,omitempty"`
	ServerKey      string `json:"server_key,omitempty"`
	PSK            string `json:"psk,omitempty"`
	Version        int    `json:"version,omitempty"`
	Mode           string `json:"mode,omitempty"`
}

// InventoryUser is a local user record optionally imported during join.
type InventoryUser struct {
	Name         string `json:"name"`
	UUID         string `json:"uuid"`
	TUICPass     string `json:"tuic_pass"`
	SS2022Pass   string `json:"ss2022_pass"`
	SnellUserKey string `json:"snell_userkey"`
}

// ManagedUser is a user record issued by the center panel during sync.
type ManagedUser struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	UUID         string `json:"uuid"`
	TUICPass     string `json:"tuic_pass"`
	SS2022Pass   string `json:"ss2022_pass"`
	SnellUserKey string `json:"snell_userkey"`
}

// AgentConfig is stored at /etc/singbox-agent/config.json (mode 0600).
type AgentConfig struct {
	Protocol   int    `json:"protocol"`
	CenterURL  string `json:"center_url"`
	NodeID     string `json:"node_id"`
	NodeToken  string `json:"node_token"`
	StatePath  string `json:"state_path,omitempty"`
	StateStore string `json:"agent_state_path,omitempty"`
}

// Counter stores directional traffic byte counters.
type Counter struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

// TrafficDelta is one daily per-user traffic increment sent during sync.
type TrafficDelta struct {
	Date   string `json:"date"`
	UserID string `json:"user_id"`
	Up     int64  `json:"up"`
	Down   int64  `json:"down"`
}

// ActivityItem is one daily per-user domain or source IP hit count sent during sync.
type ActivityItem struct {
	Date   string `json:"date"`
	UserID string `json:"user_id"`
	Value  string `json:"value"`
	Count  int    `json:"count"`
}

// PendingReport freezes outbound deltas under an idempotent report_id until acknowledged.
type PendingReport struct {
	ID           string         `json:"id"`
	TrafficDelta []TrafficDelta `json:"traffic_delta,omitempty"`
	DomainCounts []ActivityItem `json:"domain_counts,omitempty"`
	SourceCounts []ActivityItem `json:"source_counts,omitempty"`
}

// AgentState is stored at /var/lib/singbox-agent/state.json (mode 0600).
type AgentState struct {
	AppliedRevision int64                         `json:"applied_revision"`
	TargetRevision  int64                         `json:"target_revision,omitempty"`
	TZOffsetMinutes int                           `json:"tz_offset"`
	LastEpoch       string                        `json:"last_epoch,omitempty"`
	LastCounters    map[string]Counter            `json:"last_counters,omitempty"`
	PendingTraffic  map[string]map[string]Counter `json:"pending_traffic,omitempty"`
	PendingDomains  map[string]int                `json:"pending_domains,omitempty"`
	PendingSources  map[string]int                `json:"pending_sources,omitempty"`
	Inflight        *PendingReport                `json:"inflight,omitempty"`
	LastSyncAt      int64                         `json:"last_sync_at,omitempty"`
	LastSampleAt    int64                         `json:"last_sample_at,omitempty"`
	LastError       string                        `json:"last_error,omitempty"`
}

// JoinRequest is sent to POST /api/agent/join.
type JoinRequest struct {
	Protocol         int             `json:"protocol"`
	JoinCode         string          `json:"join_code"`
	Hostname         string          `json:"hostname"`
	AgentVersion     string          `json:"agent_version"`
	Inbounds         []InboundInfo   `json:"inbounds"`
	ImportLocalUsers bool            `json:"import_local_users"`
	Users            []InventoryUser `json:"users,omitempty"`
}

// JoinResponse is returned by POST /api/agent/join.
type JoinResponse struct {
	Protocol      int      `json:"protocol"`
	NodeID        string   `json:"node_id"`
	NodeName      string   `json:"node_name"`
	NodeToken     string   `json:"node_token"`
	TZOffset      int      `json:"tz_offset"`
	ImportedCount int      `json:"imported_count"`
	Skipped       []string `json:"skipped"`
}

// SyncRequest is sent to POST /api/agent/sync.
type SyncRequest struct {
	Protocol        int            `json:"protocol"`
	NodeID          string         `json:"node_id"`
	AgentVersion    string         `json:"agent_version"`
	AppliedRevision int64          `json:"applied_revision"`
	ServiceRunning  bool           `json:"service_running"`
	LastError       string         `json:"last_error,omitempty"`
	Inbounds        []InboundInfo  `json:"inbounds,omitzero"`
	ReportID        string         `json:"report_id,omitempty"`
	TrafficDelta    []TrafficDelta `json:"traffic_delta,omitempty"`
	DomainCounts    []ActivityItem `json:"domain_counts,omitempty"`
	SourceCounts    []ActivityItem `json:"source_counts,omitempty"`
	Detach          bool           `json:"detach,omitempty"`
}

// SyncResponse is returned by POST /api/agent/sync.
type SyncResponse struct {
	Protocol int           `json:"protocol"`
	NodeID   string        `json:"node_id"`
	Revision int64         `json:"revision"`
	TZOffset int           `json:"tz_offset"`
	Users    []ManagedUser `json:"users"`
}

// StatusSnapshot is printed by `singbox-plus agent status`.
type StatusSnapshot struct {
	Configured         bool   `json:"configured"`
	Status             string `json:"status"`
	Management         string `json:"management"`
	Editable           bool   `json:"editable"`
	NodeID             string `json:"node_id,omitempty"`
	CenterURL          string `json:"center_url,omitempty"`
	Version            string `json:"version"`
	AppliedRevision    int64  `json:"applied_revision"`
	TargetRevision     int64  `json:"target_revision"`
	ServiceRunning     bool   `json:"service_running"`
	LastSyncAt         int64  `json:"last_sync_at,omitempty"`
	LastSampleAt       int64  `json:"last_sample_at,omitempty"`
	LastError          string `json:"last_error,omitempty"`
	PendingTrafficDays int    `json:"pending_traffic_days"`
	Socket             bool   `json:"socket"`
	Stale              bool   `json:"stale"`
}
