package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
)

// Runner executes host commands. Commands are always argv, never a shell string.
type Runner interface {
	Run(ctx context.Context, argv []string) (string, error)
}

// ExecRunner runs commands for real.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, argv []string) (string, error) {
	if len(argv) == 0 {
		return "", errors.New("agent: empty argv")
	}
	cmd, out := exec.CommandContext(ctx, argv[0], argv[1:]...), &capped{}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	s := strings.TrimSpace(out.String())
	if err != nil {
		if len(s) > 400 {
			s = s[:400] + "…"
		}
		return s, fmt.Errorf("%s: %w: %s", argv[0], err, s)
	}
	return s, nil
}

// capped keeps the first 16 MB a command writes and drops the rest.
type capped struct{ bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if room := 16<<20 - c.Len(); room > 0 {
		c.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// ErrDryRun is returned for probe commands in dry-run mode: the answer is unknown.
var ErrDryRun = errors.New("agent: dry run, command not executed")

// DryRunner records and logs commands instead of running them. Used on non-Linux dev
// machines and with ULTRAPANEL_AGENT_DRYRUN=true.
type DryRunner struct {
	Log *slog.Logger
	mu  sync.Mutex
	Ran [][]string
}

func (d *DryRunner) Run(_ context.Context, argv []string) (string, error) {
	d.mu.Lock()
	d.Ran = append(d.Ran, append([]string(nil), argv...))
	d.mu.Unlock()
	if d.Log != nil {
		d.Log.Info("dry-run", "argv", argv)
	}
	return "", ErrDryRun
}
