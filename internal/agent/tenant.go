package agent

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/mailcfg"
	"github.com/jobaid/UltraPanel/internal/storage/xfsquota"
	"github.com/jobaid/UltraPanel/internal/webstack"
)

// TenantReconciler converges one tenant's Linux identity and resource limits
// (blueprint §6): user t<uid>, home /srv/tenants/<uid>, XFS project quota,
// systemd user slice limits, linger for rootless Podman, and suspension.
//
// Every step is idempotent, so re-applying the same generation is safe.
type TenantReconciler struct {
	Root   string // tenant volume mount, e.g. /srv/tenants
	Runner Runner
	DryRun bool
	// RelayDir (webstack.Paths.RelayDir) gets each tenant's msmtp file for PHP mail;
	// "" on nodes without the web role.
	RelayDir string
	FS       HostFS
}

const maxUID = 1<<31 - 1

// ErrInvalidSpec marks specs that will never apply on any node (don't retry unchanged).
var ErrInvalidSpec = errors.New("invalid spec")

func validateTenant(s *agentv1.TenantSpec) error {
	if s.GetUnixUid() < xfsquota.MinProjectID || s.GetUnixUid() > maxUID {
		return fmt.Errorf("%w: unix_uid %d out of range", ErrInvalidSpec, s.GetUnixUid())
	}
	if s.GetUsername() != fmt.Sprintf("t%d", s.GetUnixUid()) {
		return fmt.Errorf("%w: username must be t<uid>", ErrInvalidSpec)
	}
	if h := s.GetMailRelayHost(); h != "" && (!webstack.ValidDomain(h) || !mailcfg.ValidRelayUser(s.GetMailRelayUser()) ||
		(s.MailRelayPassword != nil && !webstack.ValidRelayPassword(s.GetMailRelayPassword()))) {
		return fmt.Errorf("%w: bad mail relay %q %q", ErrInvalidSpec, h, s.GetMailRelayUser())
	}
	return nil
}

// relay writes (or removes) the tenant's msmtp file. Without a new password in the spec
// it keeps the one already in the file: the panel sends it only once.
func (t *TenantReconciler) relay(ctx context.Context, s *agentv1.TenantSpec, deleted bool) (*agentv1.Condition, error) {
	dir := path.Join(t.RelayDir, strconv.FormatUint(uint64(s.GetUnixUid()), 10))
	file := path.Join(dir, "msmtprc")
	if deleted {
		return nil, t.FS.RemoveAll(dir)
	}
	// The folder always exists: every PHP container mounts it.
	if _, err := t.Runner.Run(ctx, []string{"install", "-d", "-m", "0755", dir}); err != nil && !errors.Is(err, ErrDryRun) {
		return nil, err
	}
	if s.GetMailRelayHost() == "" {
		return nil, t.FS.RemoveAll(file)
	}
	pw := s.GetMailRelayPassword()
	if s.MailRelayPassword == nil {
		old, _ := t.FS.ReadFile(file)
		for l := range strings.Lines(string(old)) {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "password "); ok {
				pw = v
			}
		}
	}
	if pw == "" {
		return cond("MailRelay", false, "NoPassword", "the relay password was lost on this node; turn the account's mail off and on again"), nil
	}
	b, err := webstack.RenderMSMTP(s.GetMailRelayHost(), s.GetMailRelayUser(), pw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	// msmtp reads it as the tenant and wants it private to its owner.
	uid := strconv.FormatUint(uint64(s.GetUnixUid()), 10)
	if err := t.FS.WriteFile(file, b, 0o600); err != nil {
		return nil, err
	}
	if _, err := t.Runner.Run(ctx, []string{"chown", uid + ":" + uid, file}); err != nil && !errors.Is(err, ErrDryRun) {
		return nil, err
	}
	return cond("MailRelay", true, "Applied", s.GetMailRelayHost()), nil
}

// tenantPlan is the pure part of reconciliation, which keeps it unit-testable.
type tenantPlan struct {
	CreateUser [][]string // run only if the user doesn't exist yet
	Steps      [][]string // always run, in order
	Quota      [][]string // run only on XFS
}

func (t *TenantReconciler) plan(s *agentv1.TenantSpec, deleted bool) (tenantPlan, error) {
	if err := validateTenant(s); err != nil {
		return tenantPlan{}, err
	}
	uid := strconv.FormatUint(uint64(s.GetUnixUid()), 10)
	user := s.GetUsername()
	home := path.Join(t.Root, uid)
	var p tenantPlan

	if deleted {
		// Data is retained until backups and retention handle it; the login is disabled now.
		p.Steps = [][]string{
			{"usermod", "--expiredate", "1", user},
			{"loginctl", "disable-linger", user},
		}
		return p, nil
	}

	// Tenant ids are above login.defs' UID_MAX and GID_MAX. Without raising those, useradd
	// picks another group id and gives no subordinate ids, which rootless Podman needs.
	p.CreateUser = [][]string{{"useradd", "-K", "UID_MAX=" + uid, "-K", "GID_MAX=" + uid, "--uid", uid, "--user-group", "--home-dir", home,
		"--no-create-home", "--shell", "/sbin/nologin", "--comment", "UltraPanel tenant", user}}

	l := s.GetLimits()
	slice := []string{"systemctl", "set-property", "user-" + uid + ".slice"}
	if m := l.GetCpuMillicores(); m > 0 {
		slice = append(slice, fmt.Sprintf("CPUQuota=%d%%", (m+9)/10))
	} else {
		slice = append(slice, "CPUQuota=")
	}
	if b := l.GetMemoryBytes(); b > 0 {
		slice = append(slice, fmt.Sprintf("MemoryMax=%d", b), "MemorySwapMax=0")
	} else {
		slice = append(slice, "MemoryMax=infinity", "MemorySwapMax=infinity")
	}
	if n := l.GetTasksMax(); n > 0 {
		slice = append(slice, fmt.Sprintf("TasksMax=%d", n))
	} else {
		slice = append(slice, "TasksMax=infinity")
	}

	expire := ""
	if s.GetSuspended() {
		expire = "1" // account expired on 1970-01-02: no logins, SFTP or cron
	}
	p.Steps = [][]string{
		// The web servers (group up-web) may pass through to the sites, but not list the folder.
		{"install", "-d", "-m", "0710", "-o", uid, "-g", "up-web", home},
		slice,
		{"loginctl", "enable-linger", user},
		{"usermod", "--expiredate", expire, user},
	}
	if !s.GetSuspended() {
		// Lingering starts it too, but not for an expired user: after a restart of the server
		// during a suspension it would stay down. This also waits until it's ready.
		p.Steps = append(p.Steps, []string{"systemctl", "start", "user@" + uid + ".service"})
	}

	setup, err := xfsquota.SetupProjectArgv(t.Root, home, s.GetUnixUid())
	if err != nil {
		return tenantPlan{}, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	limit, err := xfsquota.LimitArgv(t.Root, s.GetUnixUid(), xfsquota.Limits{BlockBytes: l.GetDiskBytes(), Inodes: l.GetInodes()})
	if err != nil {
		return tenantPlan{}, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	p.Quota = [][]string{setup, limit}
	return p, nil
}

func cond(typ string, ok bool, reason, msg string) *agentv1.Condition {
	return &agentv1.Condition{Type: typ, Status: ok, Reason: reason, Message: msg, At: timestamppb.New(time.Now())}
}

// Apply converges the tenant. It returns the conditions to report.
func (t *TenantReconciler) Apply(ctx context.Context, s *agentv1.TenantSpec, deleted bool) ([]*agentv1.Condition, error) {
	p, err := t.plan(s, deleted)
	if err != nil {
		return nil, err
	}
	run := func(cmds [][]string) error {
		for _, argv := range cmds {
			if _, err := t.Runner.Run(ctx, argv); err != nil && !errors.Is(err, ErrDryRun) {
				return err
			}
		}
		return nil
	}

	if !deleted {
		if _, err := t.Runner.Run(ctx, []string{"getent", "passwd", s.GetUsername()}); err != nil {
			// Missing user (or dry run, where we can't know): create it.
			if err := run(p.CreateUser); err != nil {
				return nil, err
			}
		}
	}
	if err := run(p.Steps); err != nil {
		return nil, err
	}

	var conds []*agentv1.Condition
	if t.RelayDir != "" {
		c, err := t.relay(ctx, s, deleted)
		if err != nil {
			return nil, err
		}
		if c != nil {
			conds = append(conds, c)
		}
	}
	if !deleted {
		fsType, err := t.Runner.Run(ctx, []string{"stat", "-f", "-c", "%T", t.Root})
		switch {
		case errors.Is(err, ErrDryRun):
			run(p.Quota)
			conds = append(conds, cond("QuotaApplied", true, "DryRun", "XFS project quota planned, not applied"))
		case err != nil:
			conds = append(conds, cond("QuotaApplied", false, "StatFailed", err.Error()))
		case fsType != "xfs":
			conds = append(conds, cond("QuotaApplied", false, "NotXFS", t.Root+" is "+fsType+"; mount an XFS volume with prjquota"))
		default:
			if err := run(p.Quota); err != nil {
				return nil, err
			}
			conds = append(conds, cond("QuotaApplied", true, "Applied", ""))
		}
	}

	switch {
	case t.DryRun:
		conds = append(conds, cond("Ready", true, "DryRun", "commands were planned and logged, not executed (dry-run node)"))
	case deleted:
		conds = append(conds, cond("Ready", true, "Disabled", "tenant disabled; data retained"))
	case s.GetSuspended():
		conds = append(conds, cond("Ready", true, "Suspended", ""))
	default:
		conds = append(conds, cond("Ready", true, "Applied", ""))
	}
	return conds, nil
}
