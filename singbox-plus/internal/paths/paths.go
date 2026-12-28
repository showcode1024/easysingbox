// Package paths centralizes default filesystem paths, loopback ports, and
// protocol constants shared by singbox-plus packages.
package paths

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	// V2RayAPIPort is the loopback-only V2Ray StatsService port.
	V2RayAPIPort = 41453
	// V2RayAPIAddr is the default loopback address for V2Ray StatsService.
	V2RayAPIAddr = "127.0.0.1:41453"
	// FailoverAPIPort is the loopback-only Clash API port used by failover.
	FailoverAPIPort = 41452
	// FailoverAPIAddr is the default loopback address for Clash API failover.
	FailoverAPIAddr = "127.0.0.1:41452"
	// FailoverPrefix is the selector outbound tag prefix managed by failover.
	FailoverPrefix = "failover-"
	// OutboundPrefix is the rendered landing outbound tag prefix.
	OutboundPrefix = "out-"

	// SS2022Method is the inbound Shadowsocks 2022 cipher method.
	SS2022Method = "2022-blake3-aes-128-gcm"
	// DefaultSS2022Pass is the preset server key used in non-interactive (-y) installs.
	DefaultSS2022Pass = "iE4r2V8mKp1sQ9xLw7tZnA=="
	// DefaultUserSS2022Pass is the preset per-user SS-2022 key used in non-interactive (-y) installs.
	DefaultUserSS2022Pass = "TKNvIY1ASXkj1+pGGEDCJg=="
	// SnellVersion is the inbound Snell protocol version.
	SnellVersion = 6
	// SnellMode is the inbound Snell v6 traffic shaping mode.
	SnellMode = "default"
	// DefaultSnellPSK is the preset Snell server PSK used in non-interactive (-y) installs.
	DefaultSnellPSK = "fe9b60649f5a77ef455895c205f5858d"
	// DefaultUserSnellUserKey is the preset per-user Snell v6 userkey used in non-interactive (-y) installs.
	DefaultUserSnellUserKey = "5e5f889d423e4eb4507717a5e0d4face"
	// GeoIPCNURL is the remote rule-set URL used for blocking CN source IPs.
	GeoIPCNURL = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"
	// MinNodePort is the minimum recommended user-facing node port.
	MinNodePort = 10000

	// DefaultMaxBody is the maximum agent HTTP payload size (2 MiB).
	DefaultMaxBody = 2 * 1024 * 1024
)

// Root returns the configured test root override (TEST_ROOT), cleaned.
func Root() string {
	raw := os.Getenv("TEST_ROOT")
	if raw == "" {
		return ""
	}
	return filepath.Clean(raw)
}

// Resolve maps an absolute Unix-style system path under Root() when set.
func Resolve(p string) string {
	root := Root()
	if root == "" {
		return p
	}
	return filepath.Join(root, strings.TrimLeft(p, "/"))
}

func AgentConfig() string    { return Resolve("/etc/singbox-agent/config.json") }
func AgentDB() string        { return Resolve("/var/lib/singbox-agent/agent.db") }
func AgentStatus() string    { return Resolve("/var/lib/singbox-agent/status.json") }
func AgentSocket() string    { return Resolve("/run/singbox-agent.sock") }
func StateFile() string      { return Resolve("/etc/sing-box/state.db") }
func CoreConfig() string     { return Resolve("/etc/sing-box/config.json") }
func CoreBin() string        { return Resolve("/usr/local/bin/sing-box") }
func PlusBin() string        { return Resolve("/usr/local/libexec/singbox-plus") }
func CoreDataDir() string    { return Resolve("/var/lib/sing-box") }
func LogDir() string         { return Resolve("/var/log/sing-box") }
func LogFile() string        { return Resolve("/var/log/sing-box/sing-box.log") }
func FailoverStatus() string { return Resolve("/var/lib/singbox-failover/status.json") }
func ConfigLock() string     { return Resolve("/run/singbox-config.lock") }
func CorePIDFile() string    { return Resolve("/run/sing-box.pid") }
func InfoFile() string       { return Resolve("/root/singbox-node-info.txt") }
func YAMLFile() string       { return Resolve("/root/singbox-nodes.yaml") }
