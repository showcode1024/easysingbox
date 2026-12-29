package agent

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/activity"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/config"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/inventory"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/model"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/v2stats"
)

const (
	maxPendingDomains = activity.MaxDomainKeys
	maxPendingSources = activity.MaxSourceKeys
	staleAfterSeconds = 180
)

var statCounterRe = regexp.MustCompile(`^user>>>([^>]+)>>>traffic>>>(uplink|downlink)$`)

// Command represents one CLI action dispatched to agent.Execute.
type Command struct {
	Action      string
	URL         string
	Code        string
	Name        string
	Force       bool
	ImportLocal bool
}

// Options configures optional runtime dependencies and test hooks.
type Options struct {
	AllowLoopbackHTTP bool
	Version           string
	Stderr            io.Writer
	Probe             func(statePath string, verifyOnly bool) (string, error)
	StatsQuery        func(ctx context.Context, addr string) (*v2stats.QueryStatsResponse, error)
	Service           config.Service
	LogPath           string
	SocketPath        string
	Interval          time.Duration
	Now               func() time.Time
}

func (o Options) withDefaults() Options {
	if o.Version == "" {
		o.Version = "dev"
	}
	if o.Stderr == nil {
		o.Stderr = os.Stderr
	}
	if o.Probe == nil {
		o.Probe = config.ProbeCore
	}
	if o.StatsQuery == nil {
		o.StatsQuery = v2stats.Query
	}
	if o.LogPath == "" {
		o.LogPath = paths.LogFile()
	}
	if o.SocketPath == "" {
		o.SocketPath = paths.AgentSocket()
	}
	if o.Interval <= 0 {
		o.Interval = DefaultSyncInterval
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

type socketRequest struct {
	Cmd   string `json:"cmd"`
	Force bool   `json:"force,omitempty"`
}

type socketResponse struct {
	Result map[string]any `json:"result,omitempty"`
	Error  string         `json:"error,omitempty"`
}

type daemonCmd struct {
	req    socketRequest
	respCh chan socketResponse
}

// SampleViaSocket sends a sample-once request to the running agent daemon if available.
// If the daemon socket is absent or unreachable, it returns nil so local config changes proceed.
func SampleViaSocket(ctx context.Context, sockPath string) error {
	handled, _, err := forwardSocket(ctx, sockPath, socketRequest{Cmd: "sample-once"})
	if !handled {
		return nil
	}
	return err
}

// NotifySync queues a normal sync in the running daemon. Never start an
// independent sync or wait for the center on the local configuration path.
func NotifySync(ctx context.Context, sockPath string) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
	if err != nil {
		return
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetWriteDeadline(deadline)
	_ = json.NewEncoder(conn).Encode(socketRequest{Cmd: "sync-once"})
}

func forwardSocket(ctx context.Context, sockPath string, req socketRequest) (bool, map[string]any, error) {
	if sockPath == "" {
		return false, nil, nil
	}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return false, nil, nil
	}
	defer conn.Close()
	// A local config writer may hold the config lock while the daemon is
	// waiting for it. Respect the shorter pre-restart sampling deadline.
	deadline := time.Now().Add(30 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	data, err := json.Marshal(req)
	if err != nil {
		return true, nil, err
	}
	data = append(data, '\n')
	if _, err := conn.Write(data); err != nil {
		return true, nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 256*1024)).ReadBytes('\n')
	if err != nil {
		return true, nil, err
	}
	var resp socketResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return true, nil, err
	}
	if resp.Error != "" {
		return true, nil, errors.New(resp.Error)
	}
	return true, resp.Result, nil
}

func socketAlive(sockPath string) bool {
	if sockPath == "" {
		return false
	}
	conn, err := net.DialTimeout("unix", sockPath, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// Execute runs one agent subcommand (status, join, sample-once, sync-once, detach, or run).
func Execute(ctx context.Context, cfgPath string, cmd Command, opts Options) (map[string]any, error) {
	opts = opts.withDefaults()
	switch cmd.Action {
	case "status":
		snap := buildStatus(cfgPath, opts)
		return structToMap(snap)
	case "join":
		return executeJoin(ctx, cfgPath, cmd, opts)
	case "sample-once", "sync-once", "detach":
		if handled, res, err := forwardSocket(ctx, opts.SocketPath, socketRequest{Cmd: cmd.Action, Force: cmd.Force}); handled {
			return res, err
		}
		return executeOneShot(ctx, cfgPath, cmd, opts)
	case "run":
		return runDaemon(ctx, cfgPath, opts)
	default:
		return nil, fmt.Errorf("unknown agent subcommand: %s", cmd.Action)
	}
}

func buildStatus(cfgPath string, opts Options) model.StatusSnapshot {
	snap := model.StatusSnapshot{
		Configured: false,
		Status:     "standalone",
		Management: "standalone",
		Editable:   true,
		Version:    opts.Version,
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil || cfg == nil || cfg.NodeID == "" || cfg.NodeToken == "" {
		statePath := paths.StateFile()
		if _, pErr := opts.Probe(statePath, true); pErr == nil {
			snap.ServiceRunning = true
		}
		return snap
	}

	statePath := resolveStatePath(cfg)
	agentStatePath := resolveAgentStatePath(cfg)
	st, _ := LoadState(agentStatePath)
	if st == nil {
		st = &model.AgentState{}
	}
	_, pErr := opts.Probe(statePath, true)
	sockUp := socketAlive(opts.SocketPath)
	nowSec := opts.Now().Unix()
	stale := !sockUp || (st.LastSyncAt > 0 && nowSec-st.LastSyncAt > staleAfterSeconds)

	snap.Configured = true
	snap.Status = "managed"
	snap.Management = "managed"
	snap.Editable = false
	snap.NodeID = cfg.NodeID
	snap.CenterURL = cfg.CenterURL
	snap.AppliedRevision = st.AppliedRevision
	snap.TargetRevision = st.TargetRevision
	snap.ServiceRunning = pErr == nil
	snap.LastSyncAt = st.LastSyncAt
	snap.LastSampleAt = st.LastSampleAt
	snap.LastError = st.LastError
	snap.PendingTrafficDays = len(st.PendingTraffic)
	snap.Socket = sockUp
	snap.Stale = stale
	return snap
}

func executeJoin(ctx context.Context, cfgPath string, cmd Command, opts Options) (map[string]any, error) {
	origin, err := ValidateOrigin(cmd.URL, opts.AllowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	statePath := DefaultStatePath()
	localState, err := ReadJSONMap(statePath)
	if err != nil {
		return nil, fmt.Errorf("读取本机状态失败: %w", err)
	}
	inbounds, err := inventory.Inbounds(localState)
	if err != nil {
		return nil, err
	}
	var users []model.InventoryUser
	if cmd.ImportLocal {
		users, err = inventory.EnabledUsers(localState)
		if err != nil {
			return nil, err
		}
	}
	hostname := strings.TrimSpace(cmd.Name)
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	if hostname == "" {
		hostname = "unknown"
	}

	if inbounds == nil {
		inbounds = []model.InboundInfo{}
	}
	client, err := NewClient(origin, opts.AllowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	resp, err := client.Join(ctx, model.JoinRequest{
		Protocol:         model.ProtocolVersion,
		JoinCode:         cmd.Code,
		Hostname:         hostname,
		AgentVersion:     opts.Version,
		Inbounds:         inbounds,
		ImportLocalUsers: cmd.ImportLocal,
		Users:            users,
	})
	if err != nil {
		return nil, err
	}

	agentStatePath := DefaultAgentStatePath()
	unlock, err := fsutil.AcquireFileLock(ctx, agentStatePath+".lock", 15*time.Second)
	if err != nil {
		return nil, err
	}
	defer unlock()
	cfg := &model.AgentConfig{
		Protocol:   model.ProtocolVersion,
		CenterURL:  origin,
		NodeID:     resp.NodeID,
		NodeToken:  resp.NodeToken,
		StatePath:  statePath,
		StateStore: agentStatePath,
	}
	st := &model.AgentState{
		TZOffsetMinutes: resp.TZOffset,
	}
	if epoch, probeErr := opts.Probe(statePath, false); probeErr == nil && epoch != "" {
		sCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		statsResp, statsErr := opts.StatsQuery(sCtx, paths.V2RayAPIAddr)
		cancel()
		if statsErr == nil && statsResp != nil {
			st.LastEpoch = epoch
			st.LastCounters = parseUserCounters(statsResp.Stat)
		}
	}
	if err := SaveConfig(cfgPath, cfg); err != nil {
		return nil, err
	}
	if err := SaveState(agentStatePath, st); err != nil {
		return nil, err
	}

	r := newRunner(cfgPath, cfg, st, opts)
	if err := r.syncOnce(ctx); err != nil {
		r.redactor.Log(opts.Stderr, "initial sync after join failed: "+err.Error())
	}

	skipped := resp.Skipped
	if skipped == nil {
		skipped = []string{}
	}
	return map[string]any{
		"ok":             true,
		"node_id":        resp.NodeID,
		"node_name":      resp.NodeName,
		"imported_count": resp.ImportedCount,
		"skipped":        skipped,
	}, nil
}

func executeOneShot(ctx context.Context, cfgPath string, cmd Command, opts Options) (map[string]any, error) {
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		if cmd.Action == "detach" && errors.Is(err, os.ErrNotExist) {
			return map[string]any{"ok": true, "detached": true}, nil
		}
		return nil, err
	}
	agentStatePath := resolveAgentStatePath(cfg)
	unlock, err := fsutil.AcquireFileLock(ctx, agentStatePath+".lock", 15*time.Second)
	if err != nil {
		return nil, err
	}
	defer unlock()

	st, err := LoadState(agentStatePath)
	if err != nil {
		return nil, err
	}
	r := newRunner(cfgPath, cfg, st, opts)
	switch cmd.Action {
	case "sample-once":
		r.sampleAndScan(ctx)
		return map[string]any{"ok": true, "last_sample_at": r.state.LastSampleAt, "last_error": r.state.LastError}, nil
	case "sync-once":
		r.sampleAndScan(ctx)
		if err := r.syncOnce(ctx); err != nil {
			if errors.Is(err, ErrUnauthorized) {
				if dErr := r.detachLocal(ctx); dErr != nil {
					return nil, dErr
				}
				return map[string]any{"ok": true, "detached": true, "reason": "unauthorized"}, nil
			}
			return nil, err
		}
		return map[string]any{"ok": true, "applied_revision": r.state.AppliedRevision, "target_revision": r.state.TargetRevision}, nil
	case "detach":
		return r.detach(ctx, cmd.Force)
	default:
		return nil, fmt.Errorf("unsupported action: %s", cmd.Action)
	}
}

func runDaemon(ctx context.Context, cfgPath string, opts Options) (map[string]any, error) {
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	agentStatePath := resolveAgentStatePath(cfg)
	unlock, err := fsutil.AcquireFileLock(ctx, agentStatePath+".lock", 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer unlock()

	st, err := LoadState(agentStatePath)
	if err != nil {
		return nil, err
	}
	r := newRunner(cfgPath, cfg, st, opts)

	cmdCh := make(chan daemonCmd, 16)
	cleanupSock, err := startSocketServer(ctx, opts.SocketPath, cmdCh)
	if err != nil {
		r.redactor.Log(opts.Stderr, "socket listen warning: "+err.Error())
	} else {
		defer cleanupSock()
	}

	r.sampleAndScan(ctx)
	if err := r.syncOnce(ctx); err != nil {
		if errors.Is(err, ErrUnauthorized) {
			if dErr := r.detachLocal(ctx); dErr != nil {
				return nil, dErr
			}
			return map[string]any{"ok": true, "detached": true}, nil
		}
		r.redactor.Log(opts.Stderr, "sync failed: "+err.Error())
	}

	ticker := time.NewTicker(opts.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			r.sampleAndScan(context.Background())
			_ = r.saveState()
			return map[string]any{"ok": true, "stopped": true}, nil
		case cmd := <-cmdCh:
			res, cmdErr, stop := r.handleDaemonCmd(ctx, cmd.req)
			resp := socketResponse{Result: res}
			if cmdErr != nil {
				resp.Error = r.redactor.Redact(cmdErr.Error())
			}
			cmd.respCh <- resp
			if stop {
				return map[string]any{"ok": true, "detached": true}, nil
			}
		case <-ticker.C:
			r.sampleAndScan(ctx)
			if err := r.syncOnce(ctx); err != nil {
				if errors.Is(err, ErrUnauthorized) {
					if dErr := r.detachLocal(ctx); dErr != nil {
						return nil, dErr
					}
					return map[string]any{"ok": true, "detached": true}, nil
				}
				r.redactor.Log(opts.Stderr, "sync failed: "+err.Error())
			}
		}
	}
}

func startSocketServer(ctx context.Context, sockPath string, cmdCh chan<- daemonCmd) (func(), error) {
	if sockPath == "" {
		return func() {}, nil
	}
	if _, err := fsutil.EnsurePrivateDir(sockPath); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sockPath, 0o600)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadBytes('\n')
				if err != nil {
					return
				}
				var req socketRequest
				if err := json.Unmarshal(line, &req); err != nil {
					raw, _ := json.Marshal(socketResponse{Error: "invalid request"})
					_, _ = c.Write(append(raw, '\n'))
					return
				}
				respCh := make(chan socketResponse, 1)
				select {
				case cmdCh <- daemonCmd{req: req, respCh: respCh}:
				case <-ctx.Done():
					raw, _ := json.Marshal(socketResponse{Error: "agent shutting down"})
					_, _ = c.Write(append(raw, '\n'))
					return
				}
				var resp socketResponse
				select {
				case resp = <-respCh:
				case <-ctx.Done():
					resp = socketResponse{Error: "agent shutting down"}
				}
				raw, _ := json.Marshal(resp)
				_, _ = c.Write(append(raw, '\n'))
			}(conn)
		}
	}()
	return func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}, nil
}

type runner struct {
	cfgPath           string
	cfg               *model.AgentConfig
	statePath         string
	agentStatePath    string
	state             *model.AgentState
	opts              Options
	agg               *activity.Aggregator
	redactor          *Redactor
	client            *Client
	lastErrFromSample bool
}

func newRunner(cfgPath string, cfg *model.AgentConfig, st *model.AgentState, opts Options) *runner {
	statePath := resolveStatePath(cfg)
	localState, _ := ReadJSONMap(statePath)
	client, _ := NewClient(cfg.CenterURL, opts.AllowLoopbackHTTP)
	return &runner{
		cfgPath:        cfgPath,
		cfg:            cfg,
		statePath:      statePath,
		agentStatePath: resolveAgentStatePath(cfg),
		state:          st,
		opts:           opts,
		agg:            activity.NewAggregator(),
		redactor:       NewRedactor(cfg, localState),
		client:         client,
	}
}

func (r *runner) handleDaemonCmd(ctx context.Context, req socketRequest) (map[string]any, error, bool) {
	switch req.Cmd {
	case "sample-once":
		r.sampleAndScan(ctx)
		if r.lastErrFromSample {
			return nil, errors.New(r.state.LastError), false
		}
		return map[string]any{"ok": true, "last_sample_at": r.state.LastSampleAt}, nil, false
	case "sync-once":
		r.sampleAndScan(ctx)
		err := r.syncOnce(ctx)
		if errors.Is(err, ErrUnauthorized) {
			return map[string]any{"ok": true, "detached": true}, r.detachLocal(ctx), true
		}
		return map[string]any{"ok": err == nil, "applied_revision": r.state.AppliedRevision}, err, false
	case "detach":
		res, err := r.detach(ctx, req.Force)
		return res, err, err == nil
	default:
		return nil, fmt.Errorf("unknown socket command: %s", req.Cmd), false
	}
}

func (r *runner) saveState() error {
	return SaveState(r.agentStatePath, r.state)
}

func (r *runner) manager() config.Manager {
	if r.opts.Service != nil {
		p := config.Layout(paths.Root(), r.statePath)
		return config.Manager{
			Paths:   p,
			Service: r.opts.Service,
			Sample:  func(ctx context.Context) error { r.sampleAndScan(ctx); return nil },
			Warn:    func(e error) { r.redactor.Log(r.opts.Stderr, e.Error()) },
		}
	}
	return config.NewManager(r.statePath, func(ctx context.Context) error {
		r.sampleAndScan(ctx)
		return nil
	}, func(e error) {
		r.redactor.Log(r.opts.Stderr, e.Error())
	})
}

func (r *runner) today() string {
	return r.opts.Now().UTC().Add(time.Duration(r.state.TZOffsetMinutes) * time.Minute).Format("2006-01-02")
}

func (r *runner) sampleAndScan(ctx context.Context) {
	today := r.today()
	dirty := false
	knownUsers := make(map[string]bool)

	epoch, probeErr := r.opts.Probe(r.statePath, false)
	if probeErr == nil {
		sCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		statsResp, statsErr := r.opts.StatsQuery(sCtx, paths.V2RayAPIAddr)
		cancel()
		if statsErr != nil {
			r.state.LastError = r.redactor.Redact(statsErr.Error())
			r.lastErrFromSample = true
			dirty = true
		} else {
			if r.lastErrFromSample {
				r.state.LastError = ""
				r.lastErrFromSample = false
			}
			var stats []v2stats.Stat
			if statsResp != nil {
				stats = statsResp.Stat
			}
			cur := parseUserCounters(stats)
			for uid, c := range cur {
				knownUsers[uid] = true
				var delta model.Counter
				if r.state.LastEpoch != "" && r.state.LastEpoch == epoch {
					prev := r.state.LastCounters[uid]
					if c.Up >= prev.Up {
						delta.Up = c.Up - prev.Up
					} else {
						delta.Up = c.Up
					}
					if c.Down >= prev.Down {
						delta.Down = c.Down - prev.Down
					} else {
						delta.Down = c.Down
					}
				} else {
					delta = c
				}
				if delta.Up > 0 || delta.Down > 0 {
					if r.state.PendingTraffic == nil {
						r.state.PendingTraffic = make(map[string]map[string]model.Counter)
					}
					if r.state.PendingTraffic[today] == nil {
						r.state.PendingTraffic[today] = make(map[string]model.Counter)
					}
					acc := r.state.PendingTraffic[today][uid]
					acc.Up += delta.Up
					acc.Down += delta.Down
					r.state.PendingTraffic[today][uid] = acc
				}
			}
			r.state.LastEpoch = epoch
			r.state.LastCounters = cur
			r.state.LastSampleAt = r.opts.Now().Unix()
			dirty = true
		}
	} else {
		r.state.LastError = r.redactor.Redact(probeErr.Error())
		r.lastErrFromSample = true
		dirty = true
	}

	domains, sources := r.agg.Scan(r.opts.LogPath, today, knownUsers)
	if len(domains) > 0 {
		if r.state.PendingDomains == nil {
			r.state.PendingDomains = make(map[string]int)
		}
		for k, v := range domains {
			if _, ok := r.state.PendingDomains[k]; ok || len(r.state.PendingDomains) < maxPendingDomains {
				r.state.PendingDomains[k] += v
				dirty = true
			}
		}
	}
	if len(sources) > 0 {
		if r.state.PendingSources == nil {
			r.state.PendingSources = make(map[string]int)
		}
		for k, v := range sources {
			if _, ok := r.state.PendingSources[k]; ok || len(r.state.PendingSources) < maxPendingSources {
				r.state.PendingSources[k] += v
				dirty = true
			}
		}
	}
	if dirty {
		_ = r.saveState()
	}
}

func (r *runner) freezeInflight() error {
	if r.state.Inflight != nil {
		return nil
	}
	if len(r.state.PendingTraffic) == 0 && len(r.state.PendingDomains) == 0 && len(r.state.PendingSources) == 0 {
		return nil
	}
	report := &model.PendingReport{
		ID:           randomHex32(),
		TrafficDelta: flattenTraffic(r.state.PendingTraffic),
		DomainCounts: flattenActivity(r.state.PendingDomains),
		SourceCounts: flattenActivity(r.state.PendingSources),
	}
	r.state.Inflight = report
	r.state.PendingTraffic = nil
	r.state.PendingDomains = nil
	r.state.PendingSources = nil
	return r.saveState()
}

func (r *runner) syncOnce(ctx context.Context) error {
	return r.syncOnceWithDetach(ctx, false)
}

func (r *runner) syncOnceWithDetach(ctx context.Context, detaching bool) error {
	if r.client == nil {
		c, err := NewClient(r.cfg.CenterURL, r.opts.AllowLoopbackHTTP)
		if err != nil {
			return err
		}
		r.client = c
	}
	if err := r.freezeInflight(); err != nil {
		return err
	}

	_, probeErr := r.opts.Probe(r.statePath, true)
	var inbounds []model.InboundInfo
	if stMap, err := ReadJSONMap(r.statePath); err == nil {
		if ibs, iErr := inventory.Inbounds(stMap); iErr == nil {
			inbounds = ibs
		}
	}
	req := model.SyncRequest{
		Protocol:        model.ProtocolVersion,
		NodeID:          r.cfg.NodeID,
		AgentVersion:    r.opts.Version,
		AppliedRevision: r.state.AppliedRevision,
		ServiceRunning:  probeErr == nil,
		LastError:       r.state.LastError,
		Inbounds:        inbounds,
		Detach:          detaching,
	}
	if r.state.Inflight != nil {
		req.ReportID = r.state.Inflight.ID
		req.TrafficDelta = r.state.Inflight.TrafficDelta
		req.DomainCounts = r.state.Inflight.DomainCounts
		req.SourceCounts = r.state.Inflight.SourceCounts
	}

	resp, err := r.client.Sync(ctx, r.cfg.NodeToken, req)
	if err != nil {
		if errors.Is(err, ErrUnauthorized) {
			return ErrUnauthorized
		}
		r.state.LastError = r.redactor.Redact(err.Error())
		r.lastErrFromSample = false
		_ = r.saveState()
		return err
	}

	r.state.Inflight = nil
	r.state.LastSyncAt = r.opts.Now().Unix()
	r.state.LastError = ""
	r.lastErrFromSample = false
	if detaching {
		return r.saveState()
	}
	r.state.TZOffsetMinutes = resp.TZOffset
	r.state.TargetRevision = resp.Revision
	if err := r.saveState(); err != nil {
		return err
	}

	if resp.Revision != r.state.AppliedRevision {
		if err := r.applyManagedUsers(ctx, resp.Revision, resp.Users); err != nil {
			r.state.LastError = r.redactor.Redact(err.Error())
			r.lastErrFromSample = false
			_ = r.saveState()
			return err
		}
		r.state.AppliedRevision = resp.Revision
		r.state.LastError = ""
		r.lastErrFromSample = false
		if err := r.saveState(); err != nil {
			return err
		}
		// Confirm once, outside the config lock, without replaying any report.
		// A newer revision or a missed acknowledgement waits for the next tick.
		_, probeErr := r.opts.Probe(r.statePath, true)
		ack, err := r.client.Sync(ctx, r.cfg.NodeToken, model.SyncRequest{
			Protocol: model.ProtocolVersion, NodeID: r.cfg.NodeID, AgentVersion: r.opts.Version,
			AppliedRevision: resp.Revision, ServiceRunning: probeErr == nil,
		})
		if errors.Is(err, ErrUnauthorized) {
			return ErrUnauthorized
		}
		if err != nil {
			r.redactor.Log(r.opts.Stderr, "revision acknowledgement failed: "+err.Error())
		} else if ack.Revision != resp.Revision {
			r.state.TargetRevision = ack.Revision
			return r.saveState()
		}
	}
	return nil
}

func (r *runner) applyManagedUsers(ctx context.Context, revision int64, users []model.ManagedUser) error {
	unlock, err := config.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	mgr := r.manager()
	if err := mgr.Recover(ctx); err != nil {
		return err
	}
	st, err := ReadJSONMap(r.statePath)
	if err != nil {
		return err
	}
	entries := make([]any, 0, len(users))
	for _, u := range users {
		entries = append(entries, map[string]any{
			"id":            u.ID,
			"name":          u.Name,
			"uuid":          u.UUID,
			"tuic_pass":     u.TUICPass,
			"ss2022_pass":   u.SS2022Pass,
			"snell_userkey": u.SnellUserKey,
			"enabled":       true,
			"stats_key":     u.ID,
		})
	}
	st["users"] = entries
	st["management"] = map[string]any{
		"mode":     "managed",
		"node_id":  r.cfg.NodeID,
		"revision": revision,
	}
	r.redactor = NewRedactor(r.cfg, st)
	return mgr.Apply(ctx, st, false)
}

func (r *runner) detach(ctx context.Context, force bool) (map[string]any, error) {
	if !force {
		r.sampleAndScan(ctx)
		if err := r.syncOnceWithDetach(ctx, true); err != nil && !errors.Is(err, ErrUnauthorized) {
			r.redactor.Log(r.opts.Stderr, "pre-detach sync failed: "+err.Error())
			return nil, err
		}
	}
	if err := r.detachLocal(ctx); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "detached": true}, nil
}

func (r *runner) detachLocal(ctx context.Context) error {
	unlock, err := config.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	mgr := r.manager()
	if err := mgr.Recover(ctx); err != nil {
		return err
	}
	st, err := ReadJSONMap(r.statePath)
	if err == nil && st["management"] != nil {
		st["users"] = inventory.Enabled(st)
		delete(st, "management")
		if dErr := mgr.Detach(ctx, st); dErr != nil {
			return dErr
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(r.cfgPath)
	_ = os.Remove(r.agentStatePath)
	return nil
}

func parseUserCounters(stats []v2stats.Stat) map[string]model.Counter {
	cur := make(map[string]model.Counter)
	for _, item := range stats {
		m := statCounterRe.FindStringSubmatch(item.Name)
		if len(m) != 3 || !schema.UserIDRe.MatchString(m[1]) || item.Value < 0 {
			continue
		}
		uid := m[1]
		c := cur[uid]
		if m[2] == "uplink" {
			c.Up = item.Value
		} else {
			c.Down = item.Value
		}
		cur[uid] = c
	}
	return cur
}

func flattenTraffic(src map[string]map[string]model.Counter) []model.TrafficDelta {
	var out []model.TrafficDelta
	dates := make([]string, 0, len(src))
	for d := range src {
		dates = append(dates, d)
	}
	sort.Strings(dates)
	for _, d := range dates {
		uids := make([]string, 0, len(src[d]))
		for uid := range src[d] {
			uids = append(uids, uid)
		}
		sort.Strings(uids)
		for _, uid := range uids {
			c := src[d][uid]
			if c.Up == 0 && c.Down == 0 {
				continue
			}
			out = append(out, model.TrafficDelta{Date: d, UserID: uid, Up: c.Up, Down: c.Down})
		}
	}
	return out
}

func flattenActivity(src map[string]int) []model.ActivityItem {
	if len(src) == 0 {
		return nil
	}
	keys := make([]string, 0, len(src))
	for k := range src {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]model.ActivityItem, 0, len(keys))
	for _, k := range keys {
		parts := strings.SplitN(k, "|", 3)
		if len(parts) != 3 || src[k] <= 0 {
			continue
		}
		out = append(out, model.ActivityItem{Date: parts[0], UserID: parts[1], Value: parts[2], Count: src[k]})
	}
	return out
}

func randomHex32() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func structToMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}
