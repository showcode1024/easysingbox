package agent

import (
	"context"
	"errors"

	"io"
	"os"
	"sync"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/config"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/inventory"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/v2stats"
)

// CollectorFunc queries per-user uplink/downlink counters from sing-box.
type CollectorFunc func(ctx context.Context, cfg map[string]any) (map[string]store.Counter, error)

// CoreProbeFunc identifies the running sing-box process epoch.
type CoreProbeFunc func(cfg map[string]any, verifyOnly bool) (string, error)

// Options configures an Agent instance (all fields have production defaults).
type Options struct {
	AllowLoopbackHTTP bool
	Choices           map[string]string
	Rebind            bool
	Version           string
	TransportOverride Poster
	Collector         CollectorFunc
	CoreProbe         CoreProbeFunc
	Service           config.Service
	Stderr            io.Writer
	SampleInterval    time.Duration
	SyncInterval      time.Duration
	WaitSeconds       int
}

func (o Options) withDefaults() Options {
	if o.Version == "" {
		o.Version = "dev"
	}
	if o.Collector == nil {
		o.Collector = CollectCounters
	}
	if o.CoreProbe == nil {
		o.CoreProbe = ProbeCore
	}
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	if o.SampleInterval <= 0 {
		o.SampleInterval = DefaultSampleInterval
	}
	if o.SyncInterval <= 0 {
		o.SyncInterval = DefaultSyncInterval
	}
	if o.WaitSeconds <= 0 {
		o.WaitSeconds = DefaultWaitSeconds
	}
	return o
}

// CollectCounters queries sing-box's local V2Ray StatsService directly in-process via h2c gRPC.
func CollectCounters(ctx context.Context, _ map[string]any) (map[string]store.Counter, error) {
	qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	resp, err := v2stats.Query(qCtx, v2stats.DefaultAddr)
	if err != nil {
		return nil, collectorErr("Stats API query failed: %v", err)
	}
	result := make(map[string]store.Counter)
	seen := make(map[string]struct{}, len(resp.Stat))
	for _, st := range resp.Stat {
		m := StatRe.FindStringSubmatch(st.Name)
		if m == nil {
			continue
		}
		if _, dup := seen[st.Name]; dup {
			return nil, collectorErr("Stats API returned a duplicate counter")
		}
		seen[st.Name] = struct{}{}
		if st.Value < 0 {
			return nil, collectorErr("Invalid integer: statistics byte counter")
		}
		key, dir := m[1], m[2]
		c := result[key]
		if dir == "uplink" {
			c.Uplink = st.Value
		} else {
			c.Downlink = st.Value
		}
		result[key] = c
	}
	return result, nil
}

// Coordinator owns the sing-box node agent lifecycle (register, sample, sync, wait, activity, detach).
type Coordinator struct {
	configPath         string
	config             map[string]any
	ledger             *store.Ledger
	opts               Options
	syncedInboundsHash string
	notifiedRevision   int64
	transport          *Transport
	statusMu           *sync.Mutex
}

// New opens an Agent for the existing config at configPath.
func New(configPath string, opts Options) (*Coordinator, error) {
	opts = opts.withDefaults()
	cfg, err := ReadJSONMap(configPath)
	if err != nil {
		return nil, err
	}
	if rawProto, ok := cfg["protocol"]; ok {
		p, okInt := parseInt64Exact(rawProto)
		if !okInt || p != Protocol {
			return nil, agentErr("Unsupported local agent protocol")
		}
	}
	centerURL := mapString(cfg, "center_url", "")
	if _, err := ValidateOrigin(centerURL, opts.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	dbPath := mapString(cfg, "db_path", "")
	if dbPath == "" {
		return nil, agentErr("Agent configuration is missing db_path")
	}
	path, e := store.ResolveBoltPath(dbPath)
	if e != nil {
		return nil, e
	}
	if _, e = os.Stat(path); e != nil {
		return nil, agentErr("账本缺失，请先恢复 %s，未创建空库", path)
	}
	if e = store.BackupLedger(path); e != nil {
		return nil, e
	}
	ledger, err := store.OpenLedger(dbPath)
	if err != nil {
		return nil, err
	}
	c := &Coordinator{
		configPath: configPath,
		config:     cfg,
		ledger:     ledger,
		opts:       opts,
		statusMu:   &sync.Mutex{},
	}
	if err := c.recoverLocal(); err != nil {
		return nil, err
	}
	if err := c.migrate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Ledger exposes the underlying durable Ledger.
func (a *Coordinator) Ledger() *store.Ledger { return a.ledger }

// Config returns a defensive snapshot of the current config map.
func (a *Coordinator) Config() map[string]any { return cloneMap(a.config) }

// Save atomically persists the current config snapshot to disk.
func (a *Coordinator) Save() error {
	return AtomicJSON(a.configPath, a.config)
}

func (a *Coordinator) poster(timeout time.Duration) (Poster, func(), error) {
	if a.opts.TransportOverride != nil {
		return a.opts.TransportOverride, func() {}, nil
	}
	if a.transport != nil {
		return a.transport, func() {}, nil
	}
	tr, err := NewTransport(
		mapString(a.config, "center_url", ""),
		mapString(a.config, "node_token", ""),
		a.opts.Version,
		a.opts.AllowLoopbackHTTP,
		timeout,
	)
	if err != nil {
		return nil, nil, err
	}
	a.transport = tr
	return tr, func() {}, nil
}

func (a *Coordinator) readState() (map[string]any, error) {
	statePath := mapString(a.config, "state_path", DefaultStatePath())
	return ReadJSONMap(statePath)
}

func (a *Coordinator) subscriptionInbounds() ([]map[string]any, error) {
	state, err := a.readState()
	if err != nil {
		return nil, err
	}
	return inventory.Inbounds(state)
}
func revoked(err error, cfg map[string]any) bool {
	var te *TransportError
	return errors.As(err, &te) && te.Status == 410 && (te.Code == "node_deleted" || te.Code == "node_detached") && te.NodeID != "" && te.NodeID == mapString(cfg, "node_id", "") && te.RegistrationID != "" && te.RegistrationID == mapString(cfg, "registration_id", "")
}
func truncateRunes(s string, maxLen int) string {
	return fsutil.TruncateRunes(s, maxLen)
}

func (a *Coordinator) isRunning() bool {
	_, err := a.opts.CoreProbe(a.config, false)
	return err == nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
