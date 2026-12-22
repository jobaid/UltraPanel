package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	perconamysql "github.com/jobaid/UltraPanel/internal/datastore/percona_mysql"
)

// MoveDB is the part of the Percona store an account move uses (perconamysql.Store).
type MoveDB interface {
	TenantUsers(ctx context.Context, uid uint32) ([]perconamysql.UserHash, error)
	ImportUsers(ctx context.Context, us []perconamysql.UserHash) error
	LockUsers(ctx context.Context, uid uint32, lock bool) error
}

// Mover runs the node's part of account moves (ADR-028). On the old node it keeps the
// move ticket, serves Pull to the new node, and freezes, thaws and finally removes the
// tenant. On the new node it pulls the home, the databases, the users and the certificates.
type Mover struct {
	Root                   string // tenant homes, e.g. /srv/tenants
	Dir                    string // move tickets (root only), e.g. <state dir>/moves
	Self                   string // this binary: rsync runs "<Self> tunnel <move>" as its remote shell
	MySQLSocket, MySQLUser string
	CertFiles              func(name string) (cert, key string) // the web role's certificate paths
	DB                     MoveDB                               // nil: no Percona (dry run)
	Runner                 Runner
	FS                     HostFS
	// Dial opens the agent of another node (mTLS, verified as that node).
	Dial func(nodeID, endpoint string) (agentv1.NodeAgentClient, error)
	// Command makes a command whose stdin and stdout are streamed (exec.CommandContext).
	Command func(ctx context.Context, name string, args ...string) *exec.Cmd
	Log     *slog.Logger

	jobTable
}

// openTicket is what the old node lets the new one pull.
type openTicket struct {
	Target    string   `json:"target"`
	UID       uint32   `json:"uid"`
	Databases []string `json:"databases"`
	Domains   []string `json:"domains"`
}

// pullTicket tells the tunnel on the new node where to dial.
type pullTicket struct {
	Source   string `json:"source"`
	Endpoint string `json:"endpoint"`
}

var (
	reNodeID   = reJobID
	reEndpoint = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{1,255}$`)
	reSiteName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

func (m *Mover) ticket(id, side string) (string, error) {
	if !reJobID.MatchString(id) {
		return "", errors.New("bad move id")
	}
	return path.Join(m.Dir, id+"."+side+".json"), nil
}

func (m *Mover) readTicket(id, side string, v any) error {
	p, err := m.ticket(id, side)
	if err != nil {
		return err
	}
	b, err := m.FS.ReadFile(p)
	if err != nil {
		return fmt.Errorf("no open move %s here", id)
	}
	return json.Unmarshal(b, v)
}

func (m *Mover) writeTicket(id, side string, v any) error {
	p, err := m.ticket(id, side)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(v)
	return m.FS.WriteFile(p, b, 0o600)
}

// ReadPullTicket is for the tunnel command.
func ReadPullTicket(fs HostFS, dir, id string) (source, endpoint string, err error) {
	var t pullTicket
	err = (&Mover{Dir: dir, FS: fs}).readTicket(id, "pull", &t)
	return t.Source, t.Endpoint, err
}

func csv(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// Start checks a move job and runs it in the background. Move jobs don't wait for backups.
func (m *Mover) Start(req *agentv1.RunJobRequest) error {
	id, p, uid := req.GetJobId(), req.GetParams(), req.GetUnixUid()
	if !reJobID.MatchString(id) {
		return fmt.Errorf("%w: bad job id", ErrInvalidSpec)
	}
	if uid < 100000 || uid > maxUID {
		return fmt.Errorf("%w: bad uid", ErrInvalidSpec)
	}
	move := p["move_id"]
	if _, err := m.ticket(move, "open"); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	dbs, sites := csv(p["databases"]), csv(p["domains"])
	for _, d := range dbs {
		if !reDBName.MatchString(d) || tenantPrefix(uid, d) != nil {
			return fmt.Errorf("%w: database %q is not the tenant's", ErrInvalidSpec, d)
		}
	}
	for _, s := range sites {
		if !reSiteName.MatchString(s) {
			return fmt.Errorf("%w: bad site name %q", ErrInvalidSpec, s)
		}
	}
	var do func(context.Context) error
	switch req.GetKind() {
	case "move-open":
		if !reNodeID.MatchString(p["target_node"]) {
			return fmt.Errorf("%w: bad target node", ErrInvalidSpec)
		}
		do = func(context.Context) error {
			return m.writeTicket(move, "open", openTicket{Target: p["target_node"], UID: uid, Databases: dbs, Domains: sites})
		}
	case "move-copy":
		if !reNodeID.MatchString(p["source_node"]) || !reEndpoint.MatchString(p["source_endpoint"]) {
			return fmt.Errorf("%w: bad source node", ErrInvalidSpec)
		}
		do = func(ctx context.Context) error {
			return m.copy(ctx, move, uid, p["source_node"], p["source_endpoint"], p["final"] == "1", dbs, sites)
		}
	case "move-stop":
		do = func(ctx context.Context) error { return m.stop(ctx, move, uid) }
	case "move-thaw":
		do = func(ctx context.Context) error { return m.thaw(ctx, move, uid) }
	case "move-close":
		do = func(ctx context.Context) error { return m.close(ctx, move, uid, p["side"]) }
	default:
		return fmt.Errorf("%w: unknown job kind", ErrInvalidSpec)
	}
	m.launch(id, func(ctx context.Context) (map[string]string, error) { return nil, do(ctx) })
	return nil
}

func (m *Mover) home(uid uint32) string {
	return path.Join(m.Root, strconv.FormatUint(uint64(uid), 10))
}

// copy pulls the home from the old node; the final copy also pulls the databases, the
// users with their password hashes, and the sites' certificates.
func (m *Mover) copy(ctx context.Context, move string, uid uint32, source, endpoint string, final bool, dbs, sites []string) error {
	if err := m.writeTicket(move, "pull", pullTicket{Source: source, Endpoint: endpoint}); err != nil {
		return err
	}
	if _, err := m.Runner.Run(ctx, []string{"rsync", "-aHAX", "--numeric-ids", "--delete",
		"--rsh=" + m.Self + " tunnel " + move, "source:./", m.home(uid) + "/"}); err != nil && !errors.Is(err, ErrDryRun) {
		return fmt.Errorf("copy files: %v", err)
	}
	if !final {
		return nil
	}
	cl, err := m.Dial(source, endpoint)
	if err != nil {
		return err
	}
	for _, d := range dbs {
		load := m.command(ctx, "mysql", "--socket="+m.MySQLSocket, "--user="+m.MySQLUser)
		in, err := load.StdinPipe()
		if err != nil {
			return err
		}
		var stderr bytes.Buffer
		load.Stderr = &stderr
		if err := load.Start(); err != nil {
			return fmt.Errorf("load %s: %v", d, err)
		}
		perr := Tunnel(ctx, cl, move, []string{"dump", d}, nil, in)
		in.Close()
		if werr := load.Wait(); werr != nil { // the load's own error explains a broken pipe
			perr = fmt.Errorf("%v: %s", werr, tail(stderr.String()))
		}
		if perr != nil {
			return fmt.Errorf("copy database %s: %v", d, perr)
		}
	}
	var users bytes.Buffer
	if err := Tunnel(ctx, cl, move, []string{"users"}, nil, &users); err != nil {
		return fmt.Errorf("copy database users: %v", err)
	}
	var us []perconamysql.UserHash
	if err := json.Unmarshal(users.Bytes(), &us); err != nil {
		return fmt.Errorf("copy database users: %v", err)
	}
	for _, u := range us {
		if err := perconamysql.ValidateUserHash(u); err != nil || tenantPrefix(uid, u.User) != nil {
			return fmt.Errorf("copy database users: %q is not the tenant's", u.User)
		}
	}
	if len(us) > 0 {
		if m.DB == nil {
			return errors.New("copy database users: this node has no database server")
		}
		if err := m.DB.ImportUsers(ctx, us); err != nil {
			return fmt.Errorf("copy database users: %v", err)
		}
	}
	for _, s := range sites {
		var b bytes.Buffer
		if err := Tunnel(ctx, cl, move, []string{"cert", s}, nil, &b); err != nil {
			return fmt.Errorf("copy the certificate of %s: %v", s, err)
		}
		var c struct{ Cert, Key []byte }
		if json.Unmarshal(b.Bytes(), &c) != nil || len(c.Cert) == 0 || len(c.Key) == 0 {
			continue // none yet: the new node issues one
		}
		cert, key := m.CertFiles(s)
		if err := m.FS.WriteFile(key, c.Key, 0o600); err != nil {
			return err
		}
		if err := m.FS.WriteFile(cert, c.Cert, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func tail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		s = "…" + s[len(s)-400:]
	}
	// mysql quotes the bytes it stumbles over; neither protobuf nor PostgreSQL takes those.
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "?")
}

func (m *Mover) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	if m.Command != nil {
		return m.Command(ctx, name, args...)
	}
	return exec.CommandContext(ctx, name, args...)
}

func (m *Mover) open(move string, uid uint32) (openTicket, error) {
	var t openTicket
	if err := m.readTicket(move, "open", &t); err != nil {
		return t, err
	}
	if t.UID != uid {
		return t, errors.New("the move ticket is for another account")
	}
	return t, nil
}

// stop ends everything still running as the tenant (its sites already show the
// suspended page and its logins are off) and locks its MySQL users.
func (m *Mover) stop(ctx context.Context, move string, uid uint32) error {
	if _, err := m.open(move, uid); err != nil {
		return err
	}
	// pkill exits 1 when nothing matched.
	if _, err := m.Runner.Run(ctx, []string{"pkill", "-KILL", "-u", strconv.FormatUint(uint64(uid), 10)}); err != nil &&
		!errors.Is(err, ErrDryRun) && exitCode(err) != 1 {
		return fmt.Errorf("stop the tenant's processes: %v", err)
	}
	if m.DB != nil {
		return m.DB.LockUsers(ctx, uid, true)
	}
	return nil
}

// thaw undoes stop after a failed move. The panel lifts the suspension itself.
func (m *Mover) thaw(ctx context.Context, move string, uid uint32) error {
	if _, err := m.open(move, uid); err != nil {
		return err
	}
	if m.DB != nil {
		if err := m.DB.LockUsers(ctx, uid, false); err != nil {
			return err
		}
	}
	p, _ := m.ticket(move, "open")
	return m.FS.RemoveAll(p)
}

// close ends a move on one side. On the old node it removes the home and the Linux user
// (the panel already removed sites, databases and users); on the new one, the ticket.
func (m *Mover) close(ctx context.Context, move string, uid uint32, side string) error {
	switch side {
	case "target":
		p, _ := m.ticket(move, "pull")
		return m.FS.RemoveAll(p)
	case "source":
	default:
		return errors.New("bad side")
	}
	p, _ := m.ticket(move, "open")
	if !m.FS.Exists(p) {
		return nil // closed before
	}
	if _, err := m.open(move, uid); err != nil {
		return err
	}
	run := func(argv ...string) error {
		if _, err := m.Runner.Run(ctx, argv); err != nil && !errors.Is(err, ErrDryRun) && !(argv[0] == "userdel" && exitCode(err) == 6) {
			return err
		}
		return nil
	}
	if err := run("rm", "-rf", "--one-file-system", m.home(uid)); err != nil {
		return err
	}
	if err := run("userdel", "t"+strconv.FormatUint(uint64(uid), 10)); err != nil {
		return err
	}
	return m.FS.RemoveAll(p)
}

// rsyncSender rewrites the rsync sender command the tunnel passes on so that it reads the
// tenant's home and nothing else: a fixed shape, no options that follow links out of it.
func rsyncSender(argv []string, home string) ([]string, error) {
	bad := errors.New("not an allowed rsync command")
	if len(argv) < 6 || argv[0] != "rsync" || argv[1] != "--server" || argv[2] != "--sender" {
		return nil, bad
	}
	n := len(argv)
	if argv[n-2] != "." || (argv[n-1] != "." && argv[n-1] != "./") {
		return nil, bad
	}
	out := []string{"rsync", "--server", "--sender"}
	for _, a := range argv[3 : n-2] {
		flags, _, _ := strings.Cut(a, ".")
		switch {
		case a == "--numeric-ids":
		case reShortFlags.MatchString(a) && !strings.ContainsAny(flags, "LkM"):
		default:
			return nil, bad
		}
		out = append(out, a)
	}
	return append(out, ".", home+"/"), nil
}

var reShortFlags = regexp.MustCompile(`^-[A-Za-z]+(\.[A-Za-z]*)?$`)

// Serve answers one Pull from the node the account moves to.
func (m *Mover) Serve(stream agentv1.NodeAgent_PullServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	var t openTicket
	if m.readTicket(first.GetMoveId(), "open", &t) != nil || t.Target == "" || PeerNode(stream.Context()) != t.Target {
		return status.Error(codes.PermissionDenied, "no open move for this node")
	}
	ctx := stream.Context()
	argv := first.GetArgv()
	reply := func(v any) error {
		b, _ := json.Marshal(v)
		return stream.Send(&agentv1.PullData{Data: b})
	}
	var cmd *exec.Cmd
	switch {
	case slices.Equal(argv, []string{"users"}):
		us := []perconamysql.UserHash{}
		if m.DB != nil {
			if us, err = m.DB.TenantUsers(ctx, t.UID); err != nil {
				return status.Error(codes.Unavailable, err.Error())
			}
		}
		return reply(us)
	case len(argv) == 2 && argv[0] == "cert" && slices.Contains(t.Domains, argv[1]):
		var c struct{ Cert, Key []byte }
		if m.CertFiles != nil {
			cert, key := m.CertFiles(argv[1])
			c.Cert, _ = m.FS.ReadFile(cert)
			c.Key, _ = m.FS.ReadFile(key)
		}
		return reply(c)
	case len(argv) == 2 && argv[0] == "dump" && slices.Contains(t.Databases, argv[1]):
		cmd = m.command(ctx, "mysqldump", "--socket="+m.MySQLSocket, "--user="+m.MySQLUser, "--single-transaction",
			"--routines", "--triggers", "--events", "--databases", argv[1])
	default:
		rs, err := rsyncSender(argv, m.home(t.UID))
		if err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		cmd = m.command(ctx, rs[0], rs[1:]...)
	}
	return pipe(stream, cmd)
}

// pipe runs cmd with the stream as its stdin and stdout.
func pipe(stream agentv1.NodeAgent_PullServer, cmd *exec.Cmd) error {
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return status.Error(codes.Unavailable, err.Error())
	}
	go func() {
		defer in.Close()
		for {
			msg, err := stream.Recv()
			if err != nil {
				return
			}
			if len(msg.GetData()) > 0 {
				if _, err := in.Write(msg.GetData()); err != nil {
					return
				}
			}
			if msg.GetEof() {
				return
			}
		}
	}()
	buf := make([]byte, 64<<10)
	var serr error
	for {
		n, err := out.Read(buf)
		if n > 0 && serr == nil {
			serr = stream.Send(&agentv1.PullData{Data: buf[:n]})
		}
		if err != nil {
			break
		}
	}
	if err := cmd.Wait(); err != nil {
		return status.Errorf(codes.Unavailable, "%v: %s", err, tail(stderr.String()))
	}
	return serr
}

// Tunnel runs argv on the old node of a move: stdin (if any) goes there, its output comes
// to stdout. The tunnel command and the final copy use it.
func Tunnel(ctx context.Context, cl agentv1.NodeAgentClient, move string, argv []string, stdin io.Reader, stdout io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := cl.Pull(ctx)
	if err != nil {
		return err
	}
	if err := stream.Send(&agentv1.PullData{MoveId: move, Argv: argv, Eof: stdin == nil}); err != nil {
		return err
	}
	if stdin != nil {
		go func() {
			buf := make([]byte, 64<<10)
			for {
				n, err := stdin.Read(buf)
				if n > 0 && stream.Send(&agentv1.PullData{Data: buf[:n]}) != nil {
					return
				}
				if err != nil {
					stream.Send(&agentv1.PullData{Eof: true})
					stream.CloseSend()
					return
				}
			}
		}()
	} else {
		stream.CloseSend()
	}
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New(status.Convert(err).Message())
		}
		if _, err := stdout.Write(msg.GetData()); err != nil {
			return err
		}
	}
}
