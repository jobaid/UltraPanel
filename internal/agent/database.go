package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	perconamysql "github.com/jobaid/UltraPanel/internal/datastore/percona_mysql"
)

const (
	kindDatabase     = "database"
	kindDatabaseUser = "database_user"
)

// DBEngine is the part of the Percona store the reconciler uses (perconamysql.Store).
type DBEngine interface {
	EnsureDatabase(ctx context.Context, name, charset, collation string) error
	DropDatabase(ctx context.Context, name string) error
	EnsureUser(ctx context.Context, u perconamysql.UserSpec) error
	DropUser(ctx context.Context, username, host string) error
}

// DryEngine validates and logs database changes without a server. It never logs passwords.
type DryEngine struct{ Log *slog.Logger }

func (d DryEngine) log(msg string, args ...any) {
	if d.Log != nil {
		d.Log.Info("dry-run mysql: "+msg, args...)
	}
}

func (d DryEngine) EnsureDatabase(_ context.Context, name, charset, collation string) error {
	if err := perconamysql.ValidateDatabase(name, charset, collation); err != nil {
		return err
	}
	d.log("ensure database", "name", name, "charset", charset, "collation", collation)
	return nil
}

func (d DryEngine) DropDatabase(_ context.Context, name string) error {
	d.log("drop database", "name", name)
	return nil
}

func (d DryEngine) EnsureUser(_ context.Context, u perconamysql.UserSpec) error {
	if err := perconamysql.ValidateUser(u); err != nil {
		return err
	}
	d.log("ensure user", "user", u.Username, "host", u.Host, "password_changed", u.Password != nil,
		"max_connections", u.MaxUserConnections, "grants", u.Grants)
	return nil
}

func (d DryEngine) DropUser(_ context.Context, username, host string) error {
	d.log("drop user", "user", username, "host", host)
	return nil
}

// DBReconciler converges tenant databases and database users on the local Percona Server.
type DBReconciler struct {
	Engine DBEngine // nil while Percona isn't reachable: changes stay queued on the master
	DryRun bool
}

var errNoPercona = errors.New("Percona Server is not reachable on this node yet")

// tenantPrefix checks that a name belongs to the spec's tenant ("t<uid>_...").
func tenantPrefix(uid uint32, name string) error {
	if uid < 100000 || !strings.HasPrefix(name, fmt.Sprintf("t%d_", uid)) {
		return fmt.Errorf("%w: %q does not belong to tenant uid %d", ErrInvalidSpec, name, uid)
	}
	return nil
}

// engineErr turns validation errors into permanent rejections; anything else is
// transient (server restarting, lock wait) and is retried by the master.
func engineErr(err error, secret string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if secret != "" { // a server error could quote the statement; never let a password through
		msg = strings.ReplaceAll(msg, secret, "[redacted]")
	}
	if errors.Is(err, perconamysql.ErrInvalid) {
		return fmt.Errorf("%w: %s", ErrInvalidSpec, msg)
	}
	return errors.New(msg)
}

func (r *DBReconciler) ready(reason, msg string) []*agentv1.Condition {
	if r.DryRun {
		reason, msg = "DryRun", "validated and logged; no database server was changed"
	}
	return []*agentv1.Condition{cond("Ready", true, reason, msg)}
}

func (r *DBReconciler) ApplyDatabase(ctx context.Context, s *agentv1.DatabaseSpec, deleted bool) ([]*agentv1.Condition, error) {
	if err := tenantPrefix(s.GetUnixUid(), s.GetName()); err != nil {
		return nil, err
	}
	if r.Engine == nil {
		return nil, errNoPercona
	}
	if deleted {
		if err := engineErr(r.Engine.DropDatabase(ctx, s.GetName()), ""); err != nil {
			return nil, err
		}
		return r.ready("Removed", "database dropped"), nil
	}
	if err := engineErr(r.Engine.EnsureDatabase(ctx, s.GetName(), s.GetCharset(), s.GetCollation()), ""); err != nil {
		return nil, err
	}
	return r.ready("Applied", ""), nil
}

func (r *DBReconciler) ApplyUser(ctx context.Context, s *agentv1.DatabaseUserSpec, deleted bool) ([]*agentv1.Condition, error) {
	if err := tenantPrefix(s.GetUnixUid(), s.GetUsername()); err != nil {
		return nil, err
	}
	if r.Engine == nil {
		return nil, errNoPercona
	}
	if deleted {
		if err := engineErr(r.Engine.DropUser(ctx, s.GetUsername(), s.GetHostPattern()), ""); err != nil {
			return nil, err
		}
		return r.ready("Removed", "user dropped"), nil
	}
	u := perconamysql.UserSpec{
		Username: s.GetUsername(), Host: s.GetHostPattern(),
		MaxUserConnections: s.GetMaxUserConnections(), Grants: map[string][]string{},
	}
	if s.Password != nil {
		if len(s.GetPassword()) < 16 {
			return nil, fmt.Errorf("%w: password too short", ErrInvalidSpec)
		}
		pw := s.GetPassword()
		u.Password = &pw
	}
	for _, g := range s.GetGrants() {
		if err := tenantPrefix(s.GetUnixUid(), g.GetDatabase()); err != nil {
			return nil, err
		}
		u.Grants[g.GetDatabase()] = g.GetPrivileges()
	}
	if err := engineErr(r.Engine.EnsureUser(ctx, u), s.GetPassword()); err != nil {
		return nil, err
	}
	return r.ready("Applied", ""), nil
}
