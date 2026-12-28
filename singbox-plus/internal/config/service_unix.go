//go:build unix

package config

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func background(ctx context.Context, s LocalService, action string) error {
	p := s.Paths
	pidfile := p.Root + "/run/sing-box.pid"
	raw, err := optional(pidfile)
	if err != nil {
		return err
	}
	if id, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && id > 1 {
		cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", id))
		if bytes.Contains(cmdline, []byte(p.Core+"\x00")) && bytes.Contains(cmdline, []byte("sing-box")) {
			if err := syscall.Kill(id, syscall.SIGTERM); err != nil && err != syscall.ESRCH {
				return err
			}
		}
	}
	for i := 0; i < 100; i++ {
		if _, err := s.Probe(); err != nil {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := s.Probe(); err == nil {
		return fmt.Errorf("原核心仍在运行，请核对进程和 PID 文件")
	}
	if action == "stop" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(pidfile), 0755); err != nil {
		return err
	}
	args := []string{p.Root + "/usr/local/libexec/singbox-plus", "wrap", "--dir", p.Root + "/var/log/sing-box", "--name", "sing-box.log", "--max", "4M", "--keep", "2", "--", p.Binary, "-D", p.Data, "-c", p.Core, "run"}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if p.Root == "" {
		u, err := user.Lookup("sing-box")
		if err != nil {
			return err
		}
		uid, err := strconv.ParseUint(u.Uid, 10, 32)
		if err != nil {
			return err
		}
		gid, err := groupID(p)
		if err != nil {
			return err
		}
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	if err := Atomic(pidfile, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0600, -1); err != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		return err
	}
	return nil
}
