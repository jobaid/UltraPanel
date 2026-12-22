package agent

import (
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
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		if len(s) > 400 {
			s = s[:400] + "…"
		}
		return s, fmt.Errorf("%s: %w: %s", argv[0], err, s)
	}
	return s, nil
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
