// Command panel-agent runs on every UltraPanel node (web, db, mail, dns roles).
//
//	panel-agent enroll -master https://panel.example.com -token opj1....   (once)
//	panel-agent [serve]                                                     (the service)
//	panel-agent tunnel <move> <host> <command...>                           (rsync's remote shell)
//
// serve runs the mTLS gRPC NodeAgent service. Only the master's control-plane
// certificate may call it, except Pull, which the node an account moves to calls.
// tunnel runs a command on the old node of a move over Pull (ADR-028).
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/acme"
	"github.com/jobaid/UltraPanel/internal/agent"
	"github.com/jobaid/UltraPanel/internal/config"
	perconamysql "github.com/jobaid/UltraPanel/internal/datastore/percona_mysql"
	"github.com/jobaid/UltraPanel/internal/enroll"
	"github.com/jobaid/UltraPanel/internal/mtls"
	"github.com/jobaid/UltraPanel/internal/version"
	"github.com/jobaid/UltraPanel/internal/webstack"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(log)
	case "enroll":
		err = enrollCmd(args)
	case "init-web": // for setup.sh: what Nginx, Apache and Varnish need to start on a new server
		var cfg config.Agent
		if cfg, err = config.LoadAgent(); err == nil {
			err = (&agent.SiteReconciler{Paths: webPaths(cfg, nil), Runner: agent.ExecRunner{}, FS: agent.RealFS{}, Log: log}).Init(context.Background())
		}
	case "tunnel":
		err = tunnelCmd(args)
	case "version":
		fmt.Println(version.Version)
	default:
		err = fmt.Errorf("unknown command %q (want serve, enroll, init-web, tunnel or version)", cmd)
	}
	if err != nil {
		log.Error("panel-agent "+cmd+" failed", "err", err)
		os.Exit(1)
	}
}

func enrollCmd(args []string) error {
	cfg, err := config.LoadAgent()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	master := fs.String("master", "", "master URL, e.g. https://panel.example.com")
	token := fs.String("token", "", "join token from the admin panel (opj1....)")
	dir := fs.String("dir", cfg.IdentityDir, "where to store the node key and certificates")
	insecure := fs.Bool("insecure-http", false, "allow an http:// master (local development only)")
	force := fs.Bool("force", false, "replace an existing node identity")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		*token = os.Getenv("ULTRAPANEL_JOIN_TOKEN") // keeps the token out of shell history if preferred
	}
	if *master == "" || *token == "" {
		return errors.New("-master and -token are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	st, err := enroll.Enroll(ctx, enroll.ClientOptions{
		MasterURL: *master, Token: *token, Dir: *dir, AgentVersion: version.Version,
		AllowHTTP: *insecure, Force: *force,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Enrolled as node %s (%s), roles %v.\nIdentity saved in %s. Start the agent with: panel-agent serve\n",
		st.Hostname, st.NodeID, st.Roles, *dir)
	return nil
}

// dialer opens the agent of another node with this node's identity (account moves).
func dialer(kp *mtls.Reloadable, ca *x509.CertPool) func(nodeID, endpoint string) (agentv1.NodeAgentClient, error) {
	return func(nodeID, endpoint string) (agentv1.NodeAgentClient, error) {
		cc, err := grpc.NewClient("passthrough:///"+endpoint, grpc.WithTransportCredentials(credentials.NewTLS(mtls.ClientConfig(kp, ca, nodeID))))
		if err != nil {
			return nil, err
		}
		return agentv1.NewNodeAgentClient(cc), nil
	}
}

// tunnelCmd is rsync's remote shell during a move: "<move> <host> <command...>".
func tunnelCmd(args []string) error {
	if len(args) < 3 {
		return errors.New("usage: panel-agent tunnel <move> <host> <command...>")
	}
	cfg, err := config.LoadAgent()
	if err != nil {
		return err
	}
	kp, err := mtls.NewReloadable(filepath.Join(cfg.IdentityDir, enroll.CertFile), filepath.Join(cfg.IdentityDir, enroll.KeyFile))
	if err != nil {
		return err
	}
	ca, err := mtls.LoadCAPool(filepath.Join(cfg.IdentityDir, enroll.CAFile))
	if err != nil {
		return err
	}
	source, endpoint, err := agent.ReadPullTicket(agent.RealFS{}, filepath.Join(cfg.StateDir, "moves"), args[0])
	if err != nil {
		return err
	}
	cl, err := dialer(kp, ca)(source, endpoint)
	if err != nil {
		return err
	}
	return agent.Tunnel(context.Background(), cl, args[0], args[2:], os.Stdin, os.Stdout)
}

func serve(log *slog.Logger) error {
	cfg, err := config.LoadAgent()
	if err != nil {
		return err
	}
	st, err := enroll.LoadState(cfg.IdentityDir)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("this node is not enrolled yet (no %s): run panel-agent enroll first",
			filepath.Join(cfg.IdentityDir, enroll.StateFile))
	}
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	kp, err := mtls.NewReloadable(filepath.Join(cfg.IdentityDir, enroll.CertFile), filepath.Join(cfg.IdentityDir, enroll.KeyFile))
	if err != nil {
		return err
	}
	ca, err := mtls.LoadCAPool(filepath.Join(cfg.IdentityDir, enroll.CAFile))
	if err != nil {
		return err
	}
	applied, err := agent.OpenAppliedStore(cfg.StateDir)
	if err != nil {
		return err
	}

	specs, err := agent.OpenSpecStore(filepath.Join(cfg.StateDir, "specs"))
	if err != nil {
		return err
	}

	var runner agent.Runner = agent.ExecRunner{}
	var hostFS agent.HostFS = agent.RealFS{}
	if cfg.DryRun {
		log.Warn("DRY-RUN mode: host commands and config writes are logged, not executed")
		runner = &agent.DryRunner{Log: log}
		hostFS = &agent.DryFS{Log: log}
	}
	svc := &agent.Service{
		NodeID: st.NodeID, Hostname: st.Hostname, Roles: st.Roles, Applied: applied, Specs: specs, Log: log,
		Tenants: &agent.TenantReconciler{Root: cfg.TenantRoot, Runner: runner, DryRun: cfg.DryRun, FS: hostFS},
	}
	if slices.Contains(st.Roles, "web") {
		sites, err := newSites(ctx, cfg, st.Roles, log, runner, hostFS, specs, applied)
		if err != nil {
			return err
		}
		svc.Sites = sites
		svc.Tenants.RelayDir = sites.Paths.RelayDir
		svc.Backups = &agent.BackupRunner{Root: cfg.TenantRoot, WorkDir: "/var/lib/ultrapanel/backup", SecretDir: "/run/ultrapanel/backup",
			Host: st.Hostname, MySQLSocket: cfg.MySQLSocket, MySQLUser: cfg.MySQLUser, StateFile: filepath.Join(cfg.StateDir, "jobs.json"),
			DryRun: cfg.DryRun, Runner: runner, FS: hostFS, Log: log}
		if err := svc.Backups.Load(); err != nil {
			return err
		}
		svc.Usage = &agent.UsageCollector{Root: cfg.TenantRoot, Cgroup: "/sys/fs/cgroup/user.slice", Runner: runner, FS: hostFS}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		svc.Moves = &agent.Mover{Root: cfg.TenantRoot, Dir: filepath.Join(cfg.StateDir, "moves"), Self: self,
			MySQLSocket: cfg.MySQLSocket, MySQLUser: cfg.MySQLUser, CertFiles: sites.Paths.CertFiles,
			Runner: runner, FS: hostFS, Dial: dialer(kp, ca), Log: log}
		svc.Imports = &agent.Importer{Root: cfg.TenantRoot, Dir: filepath.Join(cfg.StateDir, "import"), MySQLSocket: cfg.MySQLSocket, DryRun: cfg.DryRun}
		if err := os.MkdirAll(svc.Imports.Dir, 0o700); err != nil {
			return err
		}
	}
	if slices.Contains(st.Roles, "dns") {
		svc.DNS = &agent.DNSReconciler{Dir: cfg.DNSZoneDir, Conf: cfg.DNSConf, Runner: runner, FS: hostFS, Specs: specs, DryRun: cfg.DryRun}
		if err := svc.DNS.Init(); err != nil {
			return fmt.Errorf("dns role: %w", err)
		}
	}
	if slices.Contains(st.Roles, "mail") {
		svc.Mail = &agent.MailReconciler{Dir: cfg.MailDir, DKIMDir: cfg.DKIMDir, RspamdDir: cfg.RspamdDir, ValkeyConf: cfg.ValkeyConf,
			RoundcubeDir: cfg.RoundcubeDir, StateDir: cfg.StateDir, Host: st.Hostname, Runner: runner, FS: hostFS, Specs: specs, DryRun: cfg.DryRun}
		if err := svc.Mail.Init(ctx); err != nil {
			return fmt.Errorf("mail role: %w", err)
		}
	}
	srv := agent.NewServer(mtls.ServerConfig(kp, ca), svc)
	srv.SetServing(false)

	// The DB role is optional on mail/dns-only nodes. Readiness follows the local Percona.
	// The store connects lazily: until Percona answers, database changes fail as transient
	// and the master retries them.
	switch {
	case !slices.Contains(st.Roles, "db"):
		srv.SetServing(true)
	case cfg.DryRun:
		svc.DBs = &agent.DBReconciler{DryRun: true, Engine: agent.DryEngine{Log: log}}
		log.Info("dry run: database changes are validated and logged, no Percona is used")
		srv.SetServing(true)
	default:
		store, err := perconamysql.Open(cfg.MySQLSocket, cfg.MySQLUser)
		if err != nil {
			return err
		}
		defer store.Close()
		svc.DBs = &agent.DBReconciler{Engine: store}
		if svc.Usage != nil {
			svc.Usage.DBSizes = store.DatabaseSizes
			svc.Moves.DB = store
		}
		go watchMySQL(ctx, log, store, srv)
	}

	// SIGHUP reloads the node certificate after rotation (no-op where SIGHUP doesn't exist).
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := kp.Reload(); err != nil {
				log.Error("certificate reload failed", "err", err)
			} else {
				log.Info("certificate reloaded")
			}
		}
	}()

	lis, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("panel-agent listening", "addr", cfg.ListenAddr, "node_id", st.NodeID, "hostname", st.Hostname, "version", version.Version)
		errc <- srv.GRPC.Serve(lis)
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	srv.SetServing(false)
	done := make(chan struct{})
	go func() { srv.GRPC.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		srv.GRPC.Stop()
	}
	return nil
}

func webPaths(cfg config.Agent, roles []string) webstack.Paths {
	paths := webstack.DefaultPaths()
	paths.TenantRoot, paths.PHPRoot, paths.RedisRoot = cfg.TenantRoot, cfg.PHPRoot, cfg.RedisRoot
	if slices.Contains(roles, "db") {
		paths.MySQLSocketDir = path.Dir(cfg.MySQLSocket)
	}
	return paths
}

func newSites(ctx context.Context, cfg config.Agent, roles []string, log *slog.Logger, runner agent.Runner, hostFS agent.HostFS,
	specs *agent.SpecStore, applied *agent.AppliedStore) (*agent.SiteReconciler, error) {
	paths := webPaths(cfg, roles)
	certs := &agent.CertManager{
		StateFile: filepath.Join(cfg.StateDir, "certs.json"), CertFiles: paths.CertFiles, FS: hostFS, Log: log,
	}
	switch {
	case cfg.DryRun:
		certs.Disabled = "dry run: ACME not attempted; the site uses a placeholder certificate"
	default:
		iss, err := acme.New(acme.Config{
			StateDir: filepath.Join(cfg.StateDir, "acme"), Email: cfg.ACMEEmail, DirectoryURL: cfg.ACMEDir,
			Webroot: paths.ACMEWebroot, AcceptTOS: cfg.ACMETOS,
		})
		if err != nil {
			log.Warn("ACME disabled; sites use placeholder certificates", "err", err)
			certs.Disabled = "ACME disabled on this node: " + err.Error()
		} else {
			certs.Issuer = iss
		}
	}
	if err := certs.Load(); err != nil {
		return nil, err
	}
	sites := &agent.SiteReconciler{
		Paths: paths, Runner: runner, FS: hostFS, Specs: specs, Applied: applied, Certs: certs,
		StateDir: cfg.StateDir, VarnishURL: "http://" + webstack.VarnishAddr, DryRun: cfg.DryRun, Log: log,
		StartWait: 15 * time.Second, Settle: time.Second,
	}
	certs.OnIssued = func() {
		if err := sites.Reload(ctx); err != nil {
			log.Error("reload after certificate issuance", "err", err)
		}
	}
	go certs.Run(ctx)
	go sites.Run(ctx)
	return sites, nil
}

func watchMySQL(ctx context.Context, log *slog.Logger, store *perconamysql.Store, srv *agent.Server) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	last := false
	for {
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		ok := store.Ping(c) == nil
		cancel()
		if ok != last {
			log.Info("percona readiness changed", "ready", ok)
			srv.SetServing(ok)
			last = ok
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
