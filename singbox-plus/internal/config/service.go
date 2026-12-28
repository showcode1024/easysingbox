package config

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// LocalService delegates to the installed service manager. In a test root it
// can only start a child using the binaries and PID file in that root.
type LocalService struct {
	Paths    Paths
	Identify func() (string, error)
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
func (s LocalService) Restart(ctx context.Context) error {
	oldEpoch, _ := s.Probe()
	if err := s.service(ctx, "restart"); err != nil {
		return err
	}
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var previous string
	var since time.Time
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return fmt.Errorf("核心启动超时，请检查 %s", filepath.Join(s.Paths.Root, "/var/log/sing-box/sing-box.log"))
		case <-ticker.C:
			epoch, e := s.Probe()
			if e != nil || epoch == "" || (oldEpoch != "" && epoch == oldEpoch) {
				previous = ""
				continue
			}
			if previous != epoch {
				since = time.Now()
				previous = epoch
				continue
			}
			if time.Since(since) >= time.Second {
				return nil
			}
		}
	}
}
func (s LocalService) Stop(ctx context.Context) error { return s.service(ctx, "stop") }
