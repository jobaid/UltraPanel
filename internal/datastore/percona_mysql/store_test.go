package perconamysql

import (
	"slices"
	"testing"
)

func TestValidateDatabase(t *testing.T) {
	ok := [][3]string{
		{"t100001_wp", "utf8mb4", "utf8mb4_0900_ai_ci"},
		{"t100001_shop_2", "latin1", "latin1_bin"},
	}
	for _, c := range ok {
		if err := ValidateDatabase(c[0], c[1], c[2]); err != nil {
			t.Errorf("%v: %v", c, err)
		}
	}
	bad := [][3]string{
		{"wp", "utf8mb4", "utf8mb4_bin"},                          // missing tenant prefix
		{"t1_wp`; DROP DATABASE x; --", "utf8mb4", "utf8mb4_bin"}, // injection
		{"t1_WP", "utf8mb4", "utf8mb4_bin"},                       // uppercase
		{"t1_wp", "utf8mb4", "latin1_bin"},                        // mismatched collation
		{"t1_wp", "utf16", "utf16_bin"},                           // charset not allowed
	}
	for _, c := range bad {
		if err := ValidateDatabase(c[0], c[1], c[2]); err == nil {
			t.Errorf("%v: expected error", c)
		}
	}
}

func TestValidateUserGrantsStayInTenant(t *testing.T) {
	u := UserSpec{Username: "t100001_app", Host: "localhost",
		Grants: map[string][]string{"t100001_wp": {"ALL"}}}
	if err := ValidateUser(u); err != nil {
		t.Fatal(err)
	}
	u.Grants = map[string][]string{"t100002_wp": {"SELECT"}} // other tenant
	if err := ValidateUser(u); err == nil {
		t.Fatal("grant on another tenant's schema was accepted")
	}
	u.Grants = map[string][]string{"t100001_wp": {"FILE"}} // dangerous global privilege
	if err := ValidateUser(u); err == nil {
		t.Fatal("FILE privilege was accepted")
	}
	u.Grants = nil
	u.Host = "x' OR '1'='1"
	if err := ValidateUser(u); err == nil {
		t.Fatal("bad host accepted")
	}
}

func TestBackupArgv(t *testing.T) {
	argv, err := BackupArgv(BackupOptions{
		TargetDir: "/var/lib/ultrapanel/backups/2026-12-20", Socket: "/var/lib/mysql/mysql.sock",
		User: "ultrapanel_agent", Parallel: 4, Compress: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"xtrabackup", "--backup", "--target-dir=/var/lib/ultrapanel/backups/2026-12-20",
		"--socket=/var/lib/mysql/mysql.sock", "--user=ultrapanel_agent", "--parallel=4", "--compress=zstd"}
	if !slices.Equal(argv, want) {
		t.Fatalf("got %q", argv)
	}
	for _, dir := range []string{"relative/dir", "/a/../etc", "/a\nb", ""} {
		if _, err := BackupArgv(BackupOptions{TargetDir: dir, Socket: "/s", User: "u"}); err == nil {
			t.Errorf("unsafe target dir %q accepted", dir)
		}
	}
}

func TestUserHashChecks(t *testing.T) {
	if got := tenantUserLike(123); got != `t123\_%` {
		t.Fatalf("pattern %q", got)
	}
	ok := UserHash{User: "t123_app", Host: "localhost", Plugin: "caching_sha2_password", Hash: "24412430"}
	if err := ValidateUserHash(ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []UserHash{
		{User: "root", Host: "localhost", Plugin: ok.Plugin, Hash: ok.Hash},
		{User: ok.User, Host: "localhost", Plugin: "auth_socket", Hash: ok.Hash},
		{User: ok.User, Host: "localhost", Plugin: ok.Plugin, Hash: "24' OR 1"},
		{User: ok.User, Host: "localhost", Plugin: ok.Plugin, Hash: "abc"},
		{User: ok.User, Host: "localhost", Plugin: ok.Plugin, Hash: ""},
	} {
		if ValidateUserHash(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
