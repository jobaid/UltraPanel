package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	perconamysql "github.com/jobaid/UltraPanel/internal/datastore/percona_mysql"
	"github.com/jobaid/UltraPanel/internal/webstack"
)

type fakeEngine struct {
	ops  []string
	user perconamysql.UserSpec
	err  error
}

func (f *fakeEngine) EnsureDatabase(_ context.Context, name, cs, coll string) error {
	f.ops = append(f.ops, "ensure-db "+name)
	if f.err != nil {
		return f.err
	}
	return perconamysql.ValidateDatabase(name, cs, coll)
}
func (f *fakeEngine) DropDatabase(_ context.Context, name string) error {
	f.ops = append(f.ops, "drop-db "+name)
	return f.err
}
func (f *fakeEngine) EnsureUser(_ context.Context, u perconamysql.UserSpec) error {
	f.ops = append(f.ops, "ensure-user "+u.Username)
	f.user = u
	if f.err != nil {
		return f.err
	}
	return perconamysql.ValidateUser(u)
}
func (f *fakeEngine) DropUser(_ context.Context, name, host string) error {
	f.ops = append(f.ops, "drop-user "+name+"@"+host)
	return f.err
}

func TestDBReconciler(t *testing.T) {
	ctx := context.Background()
	eng := &fakeEngine{}
	r := &DBReconciler{Engine: eng}

	db := &agentv1.DatabaseSpec{UnixUid: 100001, Name: "t100001_shop", Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci"}
	if _, err := r.ApplyDatabase(ctx, db, false); err != nil {
		t.Fatal(err)
	}
	// Another tenant's name, or a name with no tenant prefix, is refused before the engine is called.
	for _, name := range []string{"t100002_shop", "mysql", "t1000011_x"} {
		bad := proto.Clone(db).(*agentv1.DatabaseSpec)
		bad.Name = name
		if _, err := r.ApplyDatabase(ctx, bad, false); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	bad := proto.Clone(db).(*agentv1.DatabaseSpec)
	bad.Collation = "latin1_bin"
	if _, err := r.ApplyDatabase(ctx, bad, false); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("charset/collation mismatch: %v", err)
	}

	pw := "Zq8-very-long-password-01"
	user := &agentv1.DatabaseUserSpec{UnixUid: 100001, Username: "t100001_app", HostPattern: "localhost",
		Password: proto.String(pw), MaxUserConnections: 15,
		Grants: []*agentv1.DatabaseUserSpec_Grant{{Database: "t100001_shop", Privileges: []string{"ALL"}}}}
	if _, err := r.ApplyUser(ctx, user, false); err != nil {
		t.Fatal(err)
	}
	if eng.user.Password == nil || *eng.user.Password != pw || eng.user.MaxUserConnections != 15 ||
		len(eng.user.Grants["t100001_shop"]) != 1 {
		t.Fatalf("user spec: %+v", eng.user)
	}
	// No password in the spec = leave it unchanged.
	noPW := proto.Clone(user).(*agentv1.DatabaseUserSpec)
	noPW.Password = nil
	if _, err := r.ApplyUser(ctx, noPW, false); err != nil || eng.user.Password != nil {
		t.Fatalf("unchanged password: %v %v", err, eng.user.Password)
	}
	// A grant on another tenant's database is refused.
	foreign := proto.Clone(user).(*agentv1.DatabaseUserSpec)
	foreign.Grants[0].Database = "t100002_shop"
	if _, err := r.ApplyUser(ctx, foreign, false); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("foreign grant: %v", err)
	}
	short := proto.Clone(user).(*agentv1.DatabaseUserSpec)
	short.Password = proto.String("short")
	if _, err := r.ApplyUser(ctx, short, false); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("short password: %v", err)
	}

	// A server error that quotes the statement never carries the password out.
	eng.err = fmt.Errorf("Error 1064: syntax error near 'IDENTIFIED BY '%s''", pw)
	_, err := r.ApplyUser(ctx, user, false)
	if err == nil || strings.Contains(err.Error(), pw) || !strings.Contains(err.Error(), "[redacted]") || errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("redaction / transient: %v", err)
	}
	eng.err = nil

	if _, err := r.ApplyUser(ctx, user, true); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ApplyDatabase(ctx, db, true); err != nil {
		t.Fatal(err)
	}
	if got := eng.ops[len(eng.ops)-2:]; got[0] != "drop-user t100001_app@localhost" || got[1] != "drop-db t100001_shop" {
		t.Fatalf("ops: %q", eng.ops)
	}

	// Percona not reachable yet: transient, so the master retries.
	if _, err := (&DBReconciler{}).ApplyDatabase(ctx, db, false); err == nil || errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("no engine: %v", err)
	}
}

func TestDryEngineNeverLogsPassword(t *testing.T) {
	var buf bytes.Buffer
	r := &DBReconciler{Engine: DryEngine{Log: slog.New(slog.NewJSONHandler(&buf, nil))}, DryRun: true}
	pw := "Zq8-very-long-password-01"
	conds, err := r.ApplyUser(context.Background(), &agentv1.DatabaseUserSpec{UnixUid: 100001, Username: "t100001_app",
		HostPattern: "localhost", Password: proto.String(pw)}, false)
	if err != nil || conds[0].GetReason() != "DryRun" {
		t.Fatalf("%v %v", conds, err)
	}
	if strings.Contains(buf.String(), pw) || !strings.Contains(buf.String(), `"password_changed":true`) {
		t.Fatalf("log: %s", buf.String())
	}
}

func TestServiceDatabaseRouting(t *testing.T) {
	ctx := context.Background()
	applied, err := OpenAppliedStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	eng := &fakeEngine{}
	svc := &Service{Roles: []string{"web"}, Applied: applied, Log: log, DBs: &DBReconciler{Engine: eng}}
	req := &agentv1.ApplyRequest{ResourceId: "d1", Generation: 1, Kind: agentv1.ResourceKind_RESOURCE_KIND_DATABASE,
		Spec: &agentv1.ApplyRequest_Database{Database: &agentv1.DatabaseSpec{UnixUid: 100001, Name: "t100001_shop",
			Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci"}}}

	// Without the db role the change is rejected for good, not retried.
	resp, err := svc.Apply(ctx, req)
	if err != nil || resp.GetOutcome() != agentv1.ApplyOutcome_APPLY_OUTCOME_REJECTED || resp.GetConditions()[0].GetReason() != "NoDatabaseRole" {
		t.Fatalf("%v %v", resp, err)
	}
	svc.Roles = []string{"web", "db"}
	if resp, err = svc.Apply(ctx, req); err != nil || resp.GetOutcome() != agentv1.ApplyOutcome_APPLY_OUTCOME_APPLIED {
		t.Fatalf("%v %v", resp, err)
	}
	if resp, _ = svc.Apply(ctx, req); resp.GetOutcome() != agentv1.ApplyOutcome_APPLY_OUTCOME_STALE {
		t.Fatalf("replay: %v", resp)
	}
	list, _ := svc.ListApplied(ctx, &agentv1.ListAppliedRequest{Kind: agentv1.ResourceKind_RESOURCE_KIND_DATABASE})
	if len(list.GetEntries()) != 1 || list.GetEntries()[0].GetGeneration() != 1 {
		t.Fatalf("list: %v", list)
	}

	// A transient server error goes back as Unavailable (retried), with the password redacted.
	eng.err = errors.New("connection refused")
	_, err = svc.Apply(ctx, &agentv1.ApplyRequest{ResourceId: "u1", Generation: 1, Kind: agentv1.ResourceKind_RESOURCE_KIND_DATABASE_USER,
		Spec: &agentv1.ApplyRequest_DatabaseUser{DatabaseUser: &agentv1.DatabaseUserSpec{UnixUid: 100001,
			Username: "t100001_app", HostPattern: "localhost", Password: proto.String("Zq8-very-long-password-01")}}})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("transient: %v", err)
	}
	if _, ok := applied.Get(kindDatabaseUser, "u1"); ok {
		t.Fatal("failed apply was recorded")
	}
}

func TestQuadletMySQLMount(t *testing.T) {
	p := webstack.DefaultPaths()
	q, err := p.RenderLSPHPQuadlet(100001, "8.4")
	if err != nil || strings.Contains(string(q), "mysqld") {
		t.Fatalf("no db role: %v\n%s", err, q)
	}
	p.MySQLSocketDir = "/run/mysqld"
	if q, err = p.RenderLSPHPQuadlet(100001, "8.4"); err != nil || !strings.Contains(string(q), "\nVolume=/run/mysqld:/run/mysqld:ro\n") {
		t.Fatalf("db role: %v\n%s", err, q)
	}
	for _, bad := range []string{"run/mysqld", "/run/my sqld", "/run/mysqld/", "/run/x:/etc:rw"} {
		p.MySQLSocketDir = bad
		if _, err := p.RenderLSPHPQuadlet(100001, "8.4"); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
