package perconamysql

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"strings"
)

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// BackupOptions configures a Percona XtraBackup 8.4 physical backup.
type BackupOptions struct {
	TargetDir string   // absolute, must not exist yet or be empty
	Socket    string   // mysqld socket
	User      string   // auth_socket account
	Parallel  int      // copy threads
	Compress  bool     // --compress=zstd
	Databases []string // empty = full instance; otherwise partial backup
}

// Paths are Linux host paths: use POSIX rules (package path), not the build OS rules.
func cleanAbs(p string) error {
	if p == "" || !path.IsAbs(p) || path.Clean(p) != p || strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("perconamysql: unsafe path %q", p)
	}
	return nil
}

// BackupArgv builds the xtrabackup argv. It's executed directly, never through a shell.
func BackupArgv(o BackupOptions) ([]string, error) {
	if err := cleanAbs(o.TargetDir); err != nil {
		return nil, err
	}
	if err := cleanAbs(o.Socket); err != nil {
		return nil, err
	}
	if o.User == "" || strings.ContainsAny(o.User, " \x00\n=") {
		return nil, errors.New("perconamysql: bad backup user")
	}
	argv := []string{
		"xtrabackup", "--backup",
		"--target-dir=" + o.TargetDir,
		"--socket=" + o.Socket,
		"--user=" + o.User,
	}
	if o.Parallel > 0 {
		argv = append(argv, fmt.Sprintf("--parallel=%d", o.Parallel))
	}
	if o.Compress {
		argv = append(argv, "--compress=zstd")
	}
	if len(o.Databases) > 0 {
		for _, db := range o.Databases {
			if !reDatabase.MatchString(db) {
				return nil, fmt.Errorf("%w: database %q", ErrInvalid, db)
			}
		}
		argv = append(argv, "--databases="+strings.Join(o.Databases, " "))
	}
	return argv, nil
}

// PrepareArgv builds the argv that makes a backup consistent before restore.
func PrepareArgv(targetDir string, compressed bool) ([][]string, error) {
	if err := cleanAbs(targetDir); err != nil {
		return nil, err
	}
	var steps [][]string
	if compressed {
		steps = append(steps, []string{"xtrabackup", "--decompress", "--remove-original", "--target-dir=" + targetDir})
	}
	steps = append(steps, []string{"xtrabackup", "--prepare", "--target-dir=" + targetDir})
	return steps, nil
}

// LowPriority wraps argv so heavy I/O doesn't starve tenant workloads.
func LowPriority(argv []string) []string {
	return append([]string{"ionice", "-c3", "nice", "-n", "10"}, argv...)
}

// Run executes argv without a shell.
func Run(ctx context.Context, argv []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, errors.New("perconamysql: empty argv")
	}
	return exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
}
