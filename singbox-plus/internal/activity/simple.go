// Package activity provides lightweight in-memory aggregation of daily domain
// and source IP hit counts from sing-box log lines.
package activity

import (
	"bytes"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/schema"
)

const (
	// MaxConnEntries bounds the FIFO cache mapping connection ID -> source IP.
	MaxConnEntries = 500
	// MaxReadBytes caps each incremental read chunk.
	MaxReadBytes = 1024 * 1024
	// MaxReadPasses caps how many chunks a single Scan call processes.
	MaxReadPasses = 4
	// MaxDomainKeys caps distinct daily user|domain keys retained per Scan.
	MaxDomainKeys = 5000
	// MaxSourceKeys caps distinct daily user|source_ip keys retained per Scan.
	MaxSourceKeys = 2000
)

var (
	ansiRe   = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	connIDRe = regexp.MustCompile(`\[\s*(\d+)\s+[^\]]*\]`)
	sourceRe = regexp.MustCompile(`inbound (?:packet )?connection from (\S+)`)
	targetRe = regexp.MustCompile(`\[([^\]]+)\]\s+inbound (?:packet )?connection to (\S+)`)
)

// Aggregator incrementally scans a sing-box log file in memory with zero disk persistence.
type Aggregator struct {
	mu          sync.Mutex
	initialized bool
	ino         uint64
	offset      int64
	connIP      map[string]string
	connOrder   []string
}

// NewAggregator creates an in-memory log aggregator.
// On its first Scan call it seeks to the current end of the log file to avoid
// recounting old lines after restarts.
func NewAggregator() *Aggregator {
	return &Aggregator{
		connIP: make(map[string]string),
	}
}

// Scan reads newly appended complete lines from logPath and returns aggregated
// counts keyed as "date|userID|domain" and "date|userID|sourceIP".
func (a *Aggregator) Scan(logPath, date string, knownUserIDs map[string]bool) (map[string]int, map[string]int) {
	domains := make(map[string]int)
	sources := make(map[string]int)
	if logPath == "" || date == "" {
		return domains, sources
	}

	st, err := fsutil.StatPath(logPath)
	if err != nil {
		return domains, sources
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.initialized {
		a.initialized = true
		a.ino = st.Ino
		a.offset = st.Size
		return domains, sources
	}

	if st.Ino != a.ino || st.Size < a.offset {
		a.ino = st.Ino
		a.offset = 0
		a.connIP = make(map[string]string)
		a.connOrder = nil
	}
	if st.Size == a.offset {
		return domains, sources
	}

	f, err := os.Open(logPath)
	if err != nil {
		return domains, sources
	}
	defer f.Close()

	for pass := 0; pass < MaxReadPasses; pass++ {
		if _, err := f.Seek(a.offset, io.SeekStart); err != nil {
			break
		}
		buf := make([]byte, MaxReadBytes)
		n, readErr := f.Read(buf)
		if n <= 0 {
			break
		}
		chunk := buf[:n]
		lastNL := bytes.LastIndexByte(chunk, '\n')
		if lastNL < 0 {
			if n == MaxReadBytes {
				// Skip pathological line longer than MaxReadBytes without stalling.
				a.offset += int64(n)
				continue
			}
			break
		}
		complete := chunk[:lastNL+1]
		a.offset += int64(len(complete))
		for _, rawLine := range bytes.Split(complete[:len(complete)-1], []byte{'\n'}) {
			a.processLine(string(rawLine), date, knownUserIDs, domains, sources)
		}
		if readErr == io.EOF || a.offset >= st.Size {
			break
		}
	}
	return domains, sources
}

func (a *Aggregator) processLine(raw, date string, knownUserIDs map[string]bool, domains, sources map[string]int) {
	line := ansiRe.ReplaceAllString(strings.TrimRight(raw, "\r"), "")
	if line == "" {
		return
	}
	cidMatch := connIDRe.FindStringSubmatch(line)
	cid := ""
	if len(cidMatch) >= 2 {
		cid = cidMatch[1]
	}
	if srcMatch := sourceRe.FindStringSubmatch(line); len(srcMatch) >= 2 && cid != "" {
		if ip := parseHost(srcMatch[1]); ip != "" {
			a.rememberConnIP(cid, ip)
		}
	}
	if tgtMatch := targetRe.FindStringSubmatch(line); len(tgtMatch) >= 3 {
		uid := tgtMatch[1]
		if !knownUserIDs[uid] && !schema.UserIDRe.MatchString(uid) {
			return
		}
		host := parseHost(tgtMatch[2])
		if host == "" {
			return
		}
		dKey := date + "|" + uid + "|" + host
		if _, exists := domains[dKey]; exists || len(domains) < MaxDomainKeys {
			domains[dKey]++
		}
		if cid != "" {
			if ip := a.connIP[cid]; ip != "" {
				sKey := date + "|" + uid + "|" + ip
				if _, exists := sources[sKey]; exists || len(sources) < MaxSourceKeys {
					sources[sKey]++
				}
			}
		}
	}
}

func (a *Aggregator) rememberConnIP(cid, ip string) {
	if _, exists := a.connIP[cid]; exists {
		a.connIP[cid] = ip
		return
	}
	if len(a.connOrder) >= MaxConnEntries {
		oldest := a.connOrder[0]
		a.connOrder = a.connOrder[1:]
		delete(a.connIP, oldest)
	}
	a.connOrder = append(a.connOrder, cid)
	a.connIP[cid] = ip
}

func parseHost(endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return ""
	}
	host := endpoint
	if h, _, err := net.SplitHostPort(endpoint); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || len(host) > 253 {
		return ""
	}
	for i := 0; i < len(host); i++ {
		if host[i] <= 0x20 || host[i] == 0x7f {
			return ""
		}
	}
	return host
}
