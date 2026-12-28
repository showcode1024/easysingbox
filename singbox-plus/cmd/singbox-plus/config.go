package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/agent"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/config"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/paths"
)

func sampleBeforeRestart(ctx context.Context) error {
	return agent.SampleViaSocket(ctx, paths.AgentSocket())
}

func stateManager(path string) config.Manager {
	return config.NewManager(path, sampleBeforeRestart, func(err error) { fmt.Fprintln(os.Stderr, err) })
}

func runConfig(args []string) int {
	setPrivateUmask()
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Usage: singbox-plus config <normalize|render|info|yaml|write|apply|recover|restart> [flags]")
		return 2
	}
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	defaults := fs.Bool("defaults", false, "use installation defaults for absent legacy fields")
	force := fs.Bool("force", false, "explicit restart")
	candidate := fs.String("candidate", "", "staged local state")
	state := fs.String("state", paths.StateFile(), "local state file")
	user := fs.String("user", "", "selected export user")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		return 2
	}
	if args[0] == "apply" || args[0] == "recover" || args[0] == "restart" {
		if err := config.ApplyLocal(context.Background(), *candidate, *force, args[0], sampleBeforeRestart); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if args[0] == "write" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, int64(paths.DefaultMaxBody*4)+1))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if len(raw) > paths.DefaultMaxBody*4 {
			fmt.Fprintln(os.Stderr, "state payload exceeds 8 MiB limit")
			return 1
		}
		st, err := fsutil.DecodeObjectStrict(raw)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		out, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		out = append(out, '\n')
		if err := fsutil.AtomicWrite(*state, out, 0o600, -1); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	p := config.Layout(paths.Root(), *state)
	s, err := fsutil.ReadJSONMap(*state, int64(paths.DefaultMaxBody*4))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var out []byte
	switch args[0] {
	case "normalize":
		err = config.Normalize(s, *defaults)
		if err == nil {
			out, err = json.MarshalIndent(s, "", "  ")
			if err == nil {
				out = append(out, '\n')
			}
		}
	case "render":
		out, err = config.Render(s, p)
	case "info", "yaml":
		var info, yaml []byte
		info, yaml, err = config.Export(s, p, *user)
		if args[0] == "yaml" {
			out = yaml
		} else {
			out = info
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown config subcommand: %s\n", args[0])
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if _, err = os.Stdout.Write(out); err != nil {
		return 1
	}
	return 0
}
