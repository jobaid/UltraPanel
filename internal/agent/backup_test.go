package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
)

type exitErr int

func (e exitErr) Error() string { return "exit status" }
func (e exitErr) ExitCode() int { return int(e) }

// resticRunner answers restic and mysqldump like the real tools, by subcommand.
type resticRunner struct {
	mu     sync.Mutex
	ran    [][]string
	fail   map[string]error // by restic subcommand, argv[0], or "as:<command>" run as the tenant
	failIf func(argv []string) error
	out    map[string]string // output by the same key
	files  func() map[string]string
	seen   map[string]string // the secret files' contents while the job ran
}

func (r *resticRunner) Run(_ context.Context, argv []string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ran = append(r.ran, argv)
	key := argv[0]
	switch key {
	case "restic":
		key = argv[7]
		r.seen = r.files()
	case "setpriv":
		key = "as:" + argv[5]
	}
	if err := r.fail[key]; err != nil {
		return "Fatal: something", err
	}
	if r.failIf != nil {
		if err := r.failIf(argv); err != nil {
			return "ERROR", err
		}
	}
	if o, ok := r.out[key]; ok {
		return o, nil
	}
	if key == "backup" {
		return `{"message_type":"status","percent_done":1}` + "\n" +
			`{"message_type":"summary","snapshot_id":"4f3c2b1a","data_added":12345,"files_new":3}`, nil
	}
	return "", nil
}

func (r *resticRunner) took(sub string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.ran {
		if (a[0] == "restic" && a[7] == sub) || a[0] == sub || (a[0] == "setpriv" && "as:"+a[5] == sub) {
			return a
		}
	}
	return nil
}

const jobA = "0190cccc-0000-7000-8000-00000000e001"

func backupReq(id string) *agentv1.RunJobRequest {
	sec, _ := json.Marshal(map[string]any{"restic_password": "repo-password-0123456789abcdef",
		"rclone": map[string]string{"type": "s3", "provider": "Other", "endpoint": "https://s3.example.com", "access_key_id": "AKID", "secret_access_key": "SECRETKEY"}})
	return &agentv1.RunJobRequest{JobId: id, Kind: "backup", UnixUid: 100001, Secret: sec,
		Params: map[string]string{"repository": "bucket/panel/node-1", "retention_days": "14", "databases": "t100001_shop,t100001_blog"}}
}

func waitJob(t *testing.T, b *BackupRunner, id string) *agentv1.JobProgress {
	t.Helper()
	for range 200 {
		if j, _ := b.Get(id); j != nil && j.GetState() != agentv1.JobProgress_QUEUED && j.GetState() != agentv1.JobProgress_RUNNING {
			return j
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("job didn't finish")
	return nil
}

func TestBackupJob(t *testing.T) {
	fs := &DryFS{}
	run := &resticRunner{fail: map[string]error{"cat": exitErr(10)}, files: func() map[string]string {
		m := map[string]string{}
		for k, v := range fs.Files {
			m[k] = string(v)
		}
		return m
	}}
	state := filepath.Join(t.TempDir(), "jobs.json")
	b := &BackupRunner{Root: "/srv/tenants", WorkDir: "/var/lib/ultrapanel/backup", SecretDir: "/run/ultrapanel/backup", Host: "web1.example.net",
		MySQLSocket: "/run/mysqld/mysqld.sock", MySQLUser: "ultrapanel_agent", StateFile: state, Runner: run, FS: fs}
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	// What mysqldump would leave behind.
	fs.WriteFile("/var/lib/ultrapanel/backup/100001/databases/t100001_shop.sql", []byte("-- dump"), 0o600)
	if err := b.Start(backupReq(jobA)); err != nil {
		t.Fatal(err)
	}
	j := waitJob(t, b, jobA)
	if j.GetState() != agentv1.JobProgress_SUCCEEDED || j.GetResult()["snapshot_id"] != "4f3c2b1a" || j.GetResult()["bytes_added"] != "12345" {
		t.Fatalf("job: %v", j)
	}
	// A new repository is made; every restic call uses the job's rclone config and password file.
	initCmd := run.took("init")
	if initCmd == nil || !slices.Equal(initCmd[:7], []string{"restic", "-r", "rclone:dest:bucket/panel/node-1", "--password-file",
		"/run/ultrapanel/backup/" + jobA + ".pw", "-o", "rclone.args=serve restic --stdio --config /run/ultrapanel/backup/" + jobA + ".conf"}) {
		t.Fatalf("init: %q", initCmd)
	}
	conf := run.seen["/run/ultrapanel/backup/"+jobA+".conf"]
	if !strings.HasPrefix(conf, "[dest]\ntype = s3\nprovider = Other\nendpoint = https://s3.example.com\n") || !strings.Contains(conf, "secret_access_key = SECRETKEY\n") ||
		run.seen["/run/ultrapanel/backup/"+jobA+".pw"] != "repo-password-0123456789abcdef" {
		t.Fatalf("job secrets: %q", run.seen)
	}
	if fs.Exists("/run/ultrapanel/backup/"+jobA+".conf") || fs.Exists("/run/ultrapanel/backup/"+jobA+".pw") {
		t.Fatal("the credentials must be gone after the job")
	}
	dump := run.took("mysqldump")
	if !slices.Contains(dump, "--single-transaction") || !slices.Contains(dump, "--result-file=/var/lib/ultrapanel/backup/100001/databases/t100001_shop.sql") ||
		!slices.Contains(dump, "--socket=/run/mysqld/mysqld.sock") {
		t.Fatalf("dump: %q", dump)
	}
	bk := run.took("backup")
	if !slices.Contains(bk, "uid=100001") || !slices.Contains(bk, "web1.example.net") || !slices.Contains(bk, "/srv/tenants/100001") ||
		!slices.Contains(bk, "/var/lib/ultrapanel/backup/100001") {
		t.Fatalf("backup: %q", bk)
	}
	if !slices.Contains(bk, "/srv/tenants/100001/.local/share/containers") || !slices.Contains(bk, "/srv/tenants/100001/.cache") {
		t.Fatalf("container images and caches must be left out: %q", bk)
	}
	fg := run.took("forget")
	if !slices.Contains(fg, "14d") || !slices.Contains(fg, "--prune") || !slices.Contains(fg, "uid=100001") {
		t.Fatalf("forget: %q", fg)
	}
	if fs.Exists("/var/lib/ultrapanel/backup/100001/databases/t100001_shop.sql") {
		t.Fatal("dumps must be removed")
	}

	// Asking again changes nothing.
	n := len(run.ran)
	if err := b.Start(backupReq(jobA)); err != nil || len(run.ran) != n {
		t.Fatal("a known job must not run twice")
	}
	if j, _ := b.Get(jobA); j.GetState() != agentv1.JobProgress_SUCCEEDED {
		t.Fatal("a known job must not run twice")
	}
	// Existing repository: no init. A failed retention step is a warning, not a failure.
	run.ran, run.fail = nil, map[string]error{"forget": exitErr(11)}
	const jobB = "0190cccc-0000-7000-8000-00000000e002"
	b.Start(backupReq(jobB))
	if j := waitJob(t, b, jobB); j.GetState() != agentv1.JobProgress_SUCCEEDED || !strings.Contains(j.GetMessage(), "old snapshots weren't removed") || run.took("init") != nil {
		t.Fatalf("forget failure: %v", j)
	}
	// Exit 3: the snapshot was made but some files couldn't be read.
	run.ran, run.fail = nil, map[string]error{"backup": exitErr(3)}
	const jobP = "0190cccc-0000-7000-8000-00000000e006"
	b.Start(backupReq(jobP))
	if j := waitJob(t, b, jobP); j.GetState() != agentv1.JobProgress_SUCCEEDED || j.GetMessage() != "some files couldn't be read" || run.took("forget") == nil {
		t.Fatalf("partial snapshot: %v", j)
	}
	// Any other backup failure fails the job.
	run.ran, run.fail = nil, map[string]error{"backup": exitErr(1)}
	const jobQ = "0190cccc-0000-7000-8000-00000000e007"
	b.Start(backupReq(jobQ))
	if j := waitJob(t, b, jobQ); j.GetState() != agentv1.JobProgress_FAILED || run.took("forget") != nil {
		t.Fatalf("backup failure: %v", j)
	}
	// A wrong password (or any other open error) fails without touching data.
	run.ran, run.fail = nil, map[string]error{"cat": exitErr(12)}
	const jobC = "0190cccc-0000-7000-8000-00000000e003"
	b.Start(backupReq(jobC))
	if j := waitJob(t, b, jobC); j.GetState() != agentv1.JobProgress_FAILED || run.took("init") != nil || run.took("backup") != nil {
		t.Fatalf("open failure: %v", j)
	}
	// A dump that fails fails the job.
	run.ran, run.fail = nil, map[string]error{"mysqldump": errors.New("access denied")}
	const jobD = "0190cccc-0000-7000-8000-00000000e004"
	b.Start(backupReq(jobD))
	if j := waitJob(t, b, jobD); j.GetState() != agentv1.JobProgress_FAILED || !strings.Contains(j.GetMessage(), "dump t100001_shop") || run.took("backup") != nil {
		t.Fatalf("dump failure: %v", j)
	}

	// Job states survive a restart; a job left running fails.
	b.set("0190cccc-0000-7000-8000-00000000e005", agentv1.JobProgress_RUNNING, "", nil)
	b2 := &BackupRunner{StateFile: state}
	if err := b2.Load(); err != nil {
		t.Fatal(err)
	}
	if j, ok := b2.Get(jobA); !ok || j.GetResult()["snapshot_id"] != "4f3c2b1a" {
		t.Fatal("finished jobs should be remembered")
	}
	if j, _ := b2.Get("0190cccc-0000-7000-8000-00000000e005"); j.GetState() != agentv1.JobProgress_FAILED {
		t.Fatalf("interrupted job: %v", j)
	}
}

func TestBackupJobRefuses(t *testing.T) {
	b := &BackupRunner{StateFile: filepath.Join(t.TempDir(), "jobs.json"), Runner: &DryRunner{}, FS: &DryFS{}}
	b.Load()
	for name, mod := range map[string]func(*agentv1.RunJobRequest){
		"another tenant's database": func(r *agentv1.RunJobRequest) { r.Params["databases"] = "t100002_shop" },
		"bad database name":         func(r *agentv1.RunJobRequest) { r.Params["databases"] = "t100001_x;drop" },
		"repository escape":         func(r *agentv1.RunJobRequest) { r.Params["repository"] = "bucket/../other" },
		"repository option":         func(r *agentv1.RunJobRequest) { r.Params["repository"] = "-o x" },
		"retention":                 func(r *agentv1.RunJobRequest) { r.Params["retention_days"] = "0" },
		"system uid":                func(r *agentv1.RunJobRequest) { r.UnixUid = 0 },
		"job id":                    func(r *agentv1.RunJobRequest) { r.JobId = "../x" },
		"rclone option": func(r *agentv1.RunJobRequest) {
			r.Secret = []byte(`{"restic_password":"repo-password-0123456789abcdef","rclone":{"type":"s3","config":"/etc/shadow"}}`)
		},
		"newline in option": func(r *agentv1.RunJobRequest) {
			r.Secret = []byte(`{"restic_password":"repo-password-0123456789abcdef","rclone":{"type":"s3","endpoint":"x\n[other]"}}`)
		},
		"local backend": func(r *agentv1.RunJobRequest) {
			r.Secret = []byte(`{"restic_password":"repo-password-0123456789abcdef","rclone":{"type":"local"}}`)
		},
		"short password": func(r *agentv1.RunJobRequest) {
			r.Secret = []byte(`{"restic_password":"short","rclone":{"type":"s3"}}`)
		},
	} {
		req := backupReq("0190cccc-0000-7000-8000-00000000e0ff")
		mod(req)
		if err := b.Start(req); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Through the service: a node without the runner refuses; unknown jobs are NotFound.
	svc := &Service{Log: quiet}
	if resp, _ := svc.RunJob(context.Background(), backupReq(jobA)); resp.GetAccepted() {
		t.Fatal("a node without tenants must refuse backups")
	}
	svc.Backups = b
	if resp, _ := svc.RunJob(context.Background(), &agentv1.RunJobRequest{JobId: jobA, Kind: "shell"}); resp.GetAccepted() {
		t.Fatal("unknown job kinds must be refused")
	}
	if _, err := svc.GetJob(context.Background(), &agentv1.GetJobRequest{JobId: jobA}); err == nil {
		t.Fatal("unknown job")
	}
}

func restoreReq(id string) *agentv1.RunJobRequest {
	r := backupReq(id)
	r.Kind = "restore"
	r.Params = map[string]string{"repository": "bucket/panel/node-1", "snapshot": "4f3c2b1a", "files": "1", "databases": "t100001_shop"}
	return r
}

// index of the first command matching key (see resticRunner), or -1.
func (r *resticRunner) at(key string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, a := range r.ran {
		if (a[0] == "restic" && a[7] == key) || a[0] == key || (a[0] == "setpriv" && "as:"+a[5] == key) {
			return i
		}
	}
	return -1
}

func TestRestoreJob(t *testing.T) {
	snaps := `[{"id":"4f3c2b1a9d8e7f60","tags":["uid=100001"],"hostname":"web1.example.net"}]`
	run := &resticRunner{out: map[string]string{"snapshots": snaps}, files: func() map[string]string { return nil }}
	b := &BackupRunner{Root: "/srv/tenants", WorkDir: "/var/lib/ultrapanel/backup", SecretDir: "/run/ultrapanel/backup", Host: "web1.example.net",
		MySQLSocket: "/run/mysqld/mysqld.sock", MySQLUser: "ultrapanel_agent", StateFile: filepath.Join(t.TempDir(), "jobs.json"), Runner: run, FS: &DryFS{}}
	b.Load()
	const r1 = "0190ffff-0000-7000-8000-00000000f001"
	stage := "/srv/tenants/.restore/" + r1
	if err := b.Start(restoreReq(r1)); err != nil {
		t.Fatal(err)
	}
	if j := waitJob(t, b, r1); j.GetState() != agentv1.JobProgress_SUCCEEDED || j.GetMessage() != "" {
		t.Fatalf("restore: %v", j)
	}
	if sn := run.took("snapshots"); !slices.Contains(sn, "uid=100001") || sn[len(sn)-1] != "4f3c2b1a" {
		t.Fatalf("snapshots: %q", sn)
	}
	rs := run.took("restore")
	if !slices.Contains(rs, "--verify") || !slices.Contains(rs, stage) || !slices.Contains(rs, "/srv/tenants/100001") ||
		!slices.Contains(rs, "/var/lib/ultrapanel/backup/100001/databases/t100001_shop.sql") {
		t.Fatalf("restore: %q", rs)
	}
	if g := run.took("grep"); g[len(g)-1] != stage+"/var/lib/ultrapanel/backup/100001/databases/t100001_shop.sql" {
		t.Fatalf("dump check: %q", g)
	}
	cp := run.took("as:cp")
	if !slices.Equal(cp[:5], []string{"setpriv", "--reuid=100001", "--regid=100001", "--clear-groups", "--"}) ||
		cp[len(cp)-2] != stage+"/srv/tenants/100001" || cp[len(cp)-1] != "/srv/tenants/100001/.restore-new-0190ffff" {
		t.Fatalf("copy: %q", cp)
	}
	var mysql [][]string
	for _, a := range run.ran {
		if a[0] == "mysql" {
			mysql = append(mysql, a)
		}
	}
	if len(mysql) != 1 || mysql[0][len(mysql[0])-1] != "DROP DATABASE IF EXISTS `t100001_shop`; source "+stage+"/var/lib/ultrapanel/backup/100001/databases/t100001_shop.sql" {
		t.Fatalf("import: %q", mysql)
	}
	sw := run.took("as:sh")
	if sw[len(sw)-2] != "/srv/tenants/100001" || sw[len(sw)-1] != "0190ffff" {
		t.Fatalf("swap: %q", sw)
	}
	// Order: everything fetched and checked, the copy made, the database saved and replaced,
	// then the files swapped in and the old ones removed, and the staging folder last.
	order := []string{"snapshots", "mkdir", "restore", "grep", "as:cp", "mysqldump", "mysql", "as:sh", "as:rm", "rm"}
	for i := 1; i < len(order); i++ {
		if run.at(order[i-1]) < 0 || run.at(order[i-1]) > run.at(order[i]) {
			t.Fatalf("%s must come before %s: %q", order[i-1], order[i], run.ran)
		}
	}
	if last := run.ran[len(run.ran)-1]; last[0] != "rm" || last[len(last)-1] != stage {
		t.Fatalf("staging not removed: %q", last)
	}

	try := func(id string, setup func(), mod func(*agentv1.RunJobRequest)) *agentv1.JobProgress {
		t.Helper()
		run.ran, run.fail, run.failIf, run.out = nil, nil, nil, map[string]string{"snapshots": snaps}
		setup()
		req := restoreReq(id)
		if mod != nil {
			mod(req)
		}
		if err := b.Start(req); err != nil {
			t.Fatal(err)
		}
		return waitJob(t, b, id)
	}
	// Another account's snapshot: nothing is restored.
	j := try("0190ffff-0000-7000-8000-00000000f002", func() { run.out["snapshots"] = `[]` }, nil)
	if j.GetState() != agentv1.JobProgress_FAILED || run.took("restore") != nil {
		t.Fatalf("foreign snapshot: %v", j)
	}
	j = try("0190ffff-0000-7000-8000-00000000f003", func() { run.out["snapshots"] = `[{"id":"4f3c2b1a9d8e7f60","tags":["uid=100002"]}]` }, nil)
	if j.GetState() != agentv1.JobProgress_FAILED || run.took("restore") != nil {
		t.Fatalf("other tag: %v", j)
	}
	// An incomplete dump: nothing live changes.
	j = try("0190ffff-0000-7000-8000-00000000f004", func() { run.fail = map[string]error{"grep": exitErr(1)} }, nil)
	if j.GetState() != agentv1.JobProgress_FAILED || !strings.Contains(j.GetMessage(), "t100001_shop is incomplete") || run.took("as:cp") != nil || run.took("mysql") != nil {
		t.Fatalf("incomplete dump: %v", j)
	}
	// No room for the copy: the partial copy goes, databases and files stay.
	j = try("0190ffff-0000-7000-8000-00000000f005", func() { run.fail = map[string]error{"as:cp": exitErr(1)} }, nil)
	if j.GetState() != agentv1.JobProgress_FAILED || !strings.Contains(j.GetMessage(), "quota") || run.took("mysql") != nil || run.took("as:sh") != nil ||
		run.took("as:rm")[len(run.took("as:rm"))-1] != "/srv/tenants/100001/.restore-new-0190ffff" {
		t.Fatalf("copy failure: %v %q", j, run.ran)
	}
	// The import fails: the database is put back from the copy saved just before, files stay.
	const r6 = "0190ffff-0000-7000-8000-00000000f006"
	j = try(r6, func() {
		run.failIf = func(a []string) error {
			if a[0] == "mysql" && strings.Contains(a[len(a)-1], "/databases/t100001_shop.sql") {
				return exitErr(1)
			}
			return nil
		}
	}, nil)
	if j.GetState() != agentv1.JobProgress_FAILED || !strings.Contains(j.GetMessage(), "put back as it was") || run.took("as:sh") != nil {
		t.Fatalf("import failure: %v", j)
	}
	if m := run.ran[run.at("mysql")+1]; m[0] != "mysql" || m[len(m)-1] != "DROP DATABASE IF EXISTS `t100001_shop`; source /srv/tenants/.restore/"+r6+"/current-t100001_shop.sql" {
		t.Fatalf("put back: %q", m)
	}
	// The current database can't be saved first: it isn't touched, nor are the files.
	j = try("0190ffff-0000-7000-8000-00000000f00a", func() { run.fail = map[string]error{"mysqldump": exitErr(2)} }, nil)
	if j.GetState() != agentv1.JobProgress_FAILED || !strings.Contains(j.GetMessage(), "save t100001_shop before replacing it") ||
		run.took("mysql") != nil || run.took("as:sh") != nil || run.took("as:rm") == nil {
		t.Fatalf("safety dump failure: %v %q", j, run.ran)
	}
	// Putting it back fails too: the staging folder (with the saved copy) is kept.
	const r7 = "0190ffff-0000-7000-8000-00000000f007"
	j = try(r7, func() { run.fail = map[string]error{"mysql": exitErr(1)} }, nil)
	if j.GetState() != agentv1.JobProgress_FAILED || !strings.Contains(j.GetMessage(), "/srv/tenants/.restore/"+r7+"/current-t100001_shop.sql") {
		t.Fatalf("double failure: %v", j)
	}
	if last := run.ran[len(run.ran)-1]; last[0] == "rm" {
		t.Fatal("the staging folder must be kept when the database couldn't be put back")
	}
	// Databases only: no copy, no swap.
	j = try("0190ffff-0000-7000-8000-00000000f008", func() {}, func(r *agentv1.RunJobRequest) { delete(r.Params, "files") })
	if j.GetState() != agentv1.JobProgress_SUCCEEDED || run.took("as:cp") != nil || run.took("as:sh") != nil || slices.Contains(run.took("restore"), "/srv/tenants/100001") {
		t.Fatalf("databases only: %v %q", j, run.ran)
	}
	// Files only.
	j = try("0190ffff-0000-7000-8000-00000000f009", func() {}, func(r *agentv1.RunJobRequest) { r.Params["databases"] = "" })
	if j.GetState() != agentv1.JobProgress_SUCCEEDED || run.took("mysql") != nil || run.took("grep") != nil || run.took("as:sh") == nil {
		t.Fatalf("files only: %v", j)
	}

	for name, mod := range map[string]func(*agentv1.RunJobRequest){
		"snapshot":        func(r *agentv1.RunJobRequest) { r.Params["snapshot"] = "latest" },
		"snapshot option": func(r *agentv1.RunJobRequest) { r.Params["snapshot"] = "--target=/" },
		"nothing":         func(r *agentv1.RunJobRequest) { r.Params["files"], r.Params["databases"] = "", "" },
		"other database":  func(r *agentv1.RunJobRequest) { r.Params["databases"] = "t100002_shop" },
	} {
		req := restoreReq("0190ffff-0000-7000-8000-00000000f0ff")
		mod(req)
		if err := b.Start(req); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The swap script, run for real where a POSIX shell exists: live entries move aside,
// restored ones move in, and .cache, .config and .local stay as they were.
func TestSwapScript(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	home := t.TempDir()
	write := func(p, v string) {
		os.MkdirAll(filepath.Dir(filepath.Join(home, p)), 0o755)
		if err := os.WriteFile(filepath.Join(home, p), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("public_html/index.php", "live")
	write("added-later.txt", "live")
	write(".config/app.ini", "live")
	write(".local/share/containers/x", "live")
	write(".hidden", "live")
	write(".restore-new-abcd1234/public_html/index.php", "restored")
	write(".restore-new-abcd1234/.hidden", "restored")
	write(".restore-new-abcd1234/.config/app.ini", "restored")
	if out, err := exec.Command(sh, "-c", swapScript, "sh", filepath.ToSlash(home), "abcd1234").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	read := func(p string) string { b, _ := os.ReadFile(filepath.Join(home, p)); return string(b) }
	if read("public_html/index.php") != "restored" || read(".hidden") != "restored" || read("added-later.txt") != "" {
		t.Fatal("restored entries must replace the live ones")
	}
	if read(".config/app.ini") != "live" || read(".local/share/containers/x") != "live" {
		t.Fatal(".config and .local must stay as they were")
	}
	if read(".restore-old-abcd1234/added-later.txt") != "live" || read(".restore-old-abcd1234/public_html/index.php") != "live" {
		t.Fatal("the live entries must be moved aside")
	}
	if _, err := os.Stat(filepath.Join(home, ".restore-new-abcd1234")); !os.IsNotExist(err) {
		t.Fatal("the new folder must be gone")
	}
}
