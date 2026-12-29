package config

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/v2stats"
)

// LocalService delegates to the installed service manager. In a test root it
// can only start a child using the binaries and PID file in that root.
type LocalService struct {
	Paths    Paths
	Identify func() (string, error)
	Ready    func(context.Context) error
}

func (s LocalService) Probe() (string, error) { return s.Identify() }

func (s LocalService) Check(ctx context.Context, path string) error {
	limited, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if err := limited.Err(); err != nil {
		return err
	}
	cmd := exec.CommandContext(limited, s.Paths.Binary, "-D", s.Paths.Data, "-c", path, "check")
	if out, err := cmd.CombinedOutput(); err != nil {
		if len(out) > 1024 {
			out = out[len(out)-1024:]
		}
		return fmt.Errorf("sing-box check 失败 (%w) %s", err, out)
	}
	return nil
}

func (s LocalService) service(ctx context.Context, action string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	limited, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if s.Paths.Root == "" {
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			cmd = exec.CommandContext(limited, "systemctl", action, "sing-box")
		} else if _, err := os.Stat("/run/openrc"); err == nil {
			cmd = exec.CommandContext(limited, "rc-service", "sing-box", action)
		}
	}
	if cmd != nil {
		if out, err := cmd.CombinedOutput(); err != nil {
			if len(out) > 1024 {
				out = out[len(out)-1024:]
			}
			return fmt.Errorf("sing-box %s 失败: %w %s", action, err, out)
		}
		return nil
	}
	return background(limited, s, action)
}
func (s LocalService) ready(ctx context.Context) error {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if s.Ready != nil {
		return s.Ready(probeCtx)
	}
	_, err := v2stats.Query(probeCtx, paths.V2RayAPIAddr)
	return err
}

func (s LocalService) startupTimeout() time.Duration {
	if raw, err := os.ReadFile(s.Paths.Core); err == nil {
		if bytes.Contains(raw, []byte(`"rule_set"`)) && bytes.Contains(raw, []byte(`"remote"`)) {
			return 30 * time.Second
		}
	}
	return 15 * time.Second
}

func (s LocalService) waitReady(ctx context.Context, oldEpoch string, timeout time.Duration) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	timeoutErr := func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("核心启动超时，请检查 %s", filepath.Join(s.Paths.Root, "/var/log/sing-box/sing-box.log"))
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-waitCtx.Done():
			return timeoutErr()
		case <-ticker.C:
			if waitCtx.Err() != nil {
				return timeoutErr()
			}
			epoch, err := s.Probe()
			if err != nil || epoch == "" || (oldEpoch != "" && epoch == oldEpoch) {
				continue
			}
			if err := s.ready(waitCtx); err != nil {
				continue
			}
			afterEpoch, err := s.Probe()
			if err == nil && afterEpoch == epoch {
				return nil
			}
		}
	}
}

func (s LocalService) Restart(ctx context.Context) error {
	oldEpoch, _ := s.Probe()
	if err := s.service(ctx, "restart"); err != nil {
		return err
	}
	return s.waitReady(ctx, oldEpoch, s.startupTimeout())
}
func (s LocalService) Stop(ctx context.Context) error { return s.service(ctx, "stop") }
