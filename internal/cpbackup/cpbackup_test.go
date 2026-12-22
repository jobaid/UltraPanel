package cpbackup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"slices"
	"strings"
	"testing"
)

type entry struct {
	name, body, link string
	typ              byte
	mode             int64
}

func archive(t *testing.T, zip bool, es ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.Writer = &b
	z := gzip.NewWriter(&b)
	if zip {
		w = z
	}
	tw := tar.NewWriter(w)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Linkname: e.link, Mode: e.mode, Size: int64(len(e.body)), Uid: 7, Uname: "shop"}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		io.WriteString(tw, e.body)
	}
	tw.Close()
	if zip {
		z.Close()
	}
	return b.Bytes()
}

const top = "cpmove-shop/"

func full() []entry {
	return []entry{
		{name: top + "cp/shop", body: "PLAN=gold\nDNS=Shop.example\nDNS1=other.example\n"},
		{name: top + "addons", body: "blog.example=blog_shop.example\nlost.example=lost_shop.example\n"},
		{name: top + "pds", body: "shop.test\nbad name\nblog.example\n"},
		{name: top + "sds2", body: "blog_shop.example=blog\nmy_dev_shop.example=/home/shop/public_html/dev\ndev_shop.example=/home/shop/public_html/dev\nup_shop.example=../../etc\n"},
		{name: top + "homedir/", typ: tar.TypeDir, mode: 0o711},
		{name: top + "homedir/public_html/", typ: tar.TypeDir, mode: 0o750},
		{name: top + "homedir/public_html/index.php", body: "<?php", mode: 0o4755},
		{name: top + "homedir/public_html/copy.php", typ: tar.TypeLink, link: top + "homedir/public_html/index.php"},
		{name: top + "homedir/public_html/mailcopy", typ: tar.TypeLink, link: top + "homedir/mail/inbox"},
		{name: top + "homedir/public_html/out", typ: tar.TypeSymlink, link: "/etc/passwd"},
		{name: top + "homedir/public_html/dev/", typ: tar.TypeDir, mode: 0o700},
		{name: top + "homedir/public_html/dev/x", body: "x"},
		{name: top + "homedir/private/", typ: tar.TypeDir, mode: 0o500},
		{name: top + "homedir/pipe", typ: tar.TypeFifo},
		{name: top + "homedir/dev0", typ: tar.TypeChar},
		{name: top + "homedir/mail/inbox", body: "secret mail"},
		{name: top + "homedir/.ssh/authorized_keys", body: "ssh-ed25519 old"},
		{name: top + "homedir/www", typ: tar.TypeSymlink, link: "public_html"},
		{name: top + "homedir/backup-1.2.2026_shop.tar.gz", body: "old backup"},
		{name: top + "homedir/../../../etc/cron.d/evil", body: "evil"},
		{name: top + "mysql/shop_wp.sql", body: "CREATE DATABASE `shop_wp`;\nUSE `shop_wp`;\nCREATE TABLE a (b int);\n"},
		{name: top + "mysql/shop-wp.sql", body: "-- other\n"},
		{name: top + "mysql/shop_WP.sql", body: "-- third\n"},
		{name: top + "mysql/evil`;.sql", body: "x"},
		{name: top + "mysql/shop_wp.create", body: "x"},
		{name: top + "cron/shop", body: "* * * * * run"},
		{name: top + "psql/shop_pg.tar", body: "x"},
	}
}

func TestInspect(t *testing.T) {
	for _, zip := range []bool{true, false} {
		s, err := Inspect(bytes.NewReader(archive(t, zip, full()...)))
		if err != nil {
			t.Fatal(err)
		}
		if s.User != "shop" || len(s.Sites) != 3 {
			t.Fatalf("%+v", s)
		}
		for i, want := range []Site{{Name: "shop.example", Docroot: "public_html"}, {Name: "blog.example", Docroot: "blog"}, {Name: "dev.shop.example", Docroot: "public_html/dev"}} {
			if s.Sites[i].Name != want.Name || s.Sites[i].Docroot != want.Docroot {
				t.Errorf("site %d: %+v", i, s.Sites[i])
			}
		}
		if !slices.Equal(s.Sites[0].Aliases, []string{"shop.test"}) {
			t.Errorf("aliases %q", s.Sites[0].Aliases)
		}
		if len(s.Databases) != 3 || s.Databases[0].Suffix != "wp" || s.Databases[1].Suffix != "shop_wp" || s.Databases[2].Suffix != "wp_2" {
			t.Errorf("databases %+v", s.Databases)
		}
		if s.Files != 2 || s.Bytes != int64(len("<?php")+len("x")) { // the old backup, keys and mail don't count
			t.Errorf("%d files, %d bytes", s.Files, s.Bytes)
		}
		notes := strings.Join(s.Notes, "\n")
		for _, want := range []string{"lost.example", "my_dev.shop.example", "bad name", "up.shop.example", "evil`;", "mail aren't", "Cron", "PostgreSQL"} {
			if !strings.Contains(notes, want) {
				t.Errorf("notes lack %q:\n%s", want, notes)
			}
		}
	}
}

func TestInspectRefuses(t *testing.T) {
	good := archive(t, true, full()...)
	for name, b := range map[string][]byte{
		"empty":       nil,
		"text":        []byte("hello, this is no archive"),
		"other tar":   archive(t, true, entry{name: "x/readme", body: "hi"}),
		"cut off":     good[:len(good)-200],
		"bad gzip":    append(bytes.Clone(good[:len(good)-8]), 1, 2, 3, 4, 5, 6, 7, 8),
		"db twice":    archive(t, false, entry{name: "cp/a", body: "DNS=a.example"}, entry{name: "mysql/a_b.sql"}, entry{name: "mysql/a_b.sql"}),
		"cp only dir": archive(t, false, entry{name: "cp/", typ: tar.TypeDir}),
	} {
		if s, err := Inspect(bytes.NewReader(b)); err == nil {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

func extract(t *testing.T, b []byte, docroots ...string) (map[string]*tar.Header, map[string]string) {
	t.Helper()
	var home bytes.Buffer
	dumps := map[string]string{}
	err := Extract(bytes.NewReader(b), docroots, &home, func(name string, sql io.Reader) error {
		x, err := io.ReadAll(sql)
		dumps[name] = string(x)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*tar.Header{}
	for r := tar.NewReader(&home); ; {
		h, err := r.Next()
		if err == io.EOF {
			return got, dumps
		}
		if err != nil {
			t.Fatal(err)
		}
		got[h.Name] = h
	}
}

func TestExtract(t *testing.T) {
	got, dumps := extract(t, archive(t, true, full()...), "public_html", "public_html/dev")
	var names []string
	for n, h := range got {
		names = append(names, n)
		if h.Mode&^0o777 != 0 || h.Uid != 0 || h.Uname != "" {
			t.Errorf("%s: mode %o owner %d %q", n, h.Mode, h.Uid, h.Uname)
		}
	}
	slices.Sort(names)
	if want := []string{"private/", "public_html/", "public_html/copy.php", "public_html/dev/", "public_html/dev/x", "public_html/index.php", "public_html/out"}; !slices.Equal(names, want) {
		t.Fatalf("extracted %q", names)
	}
	if got["public_html/"].Mode != 0o755 || got["public_html/dev/"].Mode != 0o755 || got["private/"].Mode != 0o700 {
		t.Errorf("folder modes %o %o %o", got["public_html/"].Mode, got["public_html/dev/"].Mode, got["private/"].Mode)
	}
	if got["public_html/copy.php"].Linkname != "public_html/index.php" {
		t.Errorf("hard link to %q", got["public_html/copy.php"].Linkname)
	}
	if len(dumps) != 3 || dumps["shop_wp"] != "CREATE TABLE a (b int);\n" {
		t.Errorf("dumps %q", dumps)
	}

	// The home as a tar of its own.
	inner := archive(t, false, entry{name: "./public_html/a", body: "a"}, entry{name: "public_html/b", typ: tar.TypeLink, link: "./public_html/a"},
		entry{name: "../../../up", body: "u"}, entry{name: ".ssh/authorized_keys", body: "k"})
	got, _ = extract(t, archive(t, true, entry{name: "x/cp/a", body: "DNS=a.example"}, entry{name: "x/homedir.tar", body: string(inner)}))
	if len(got) != 3 || got["up"] == nil || got["public_html/a"] == nil || got["public_html/b"].Linkname != "public_html/a" {
		t.Errorf("nested home: %v", got)
	}
}

func TestCleanSQL(t *testing.T) {
	row := "INSERT INTO `p` VALUES ('DEFINER=`a`@`b` " + strings.Repeat("x", 200_000) + " USE `other`');\n"
	// A row longer than the buffer, whose second piece looks like a statement of its own.
	split := "INSERT INTO `p` VALUES ('"
	row += split + strings.Repeat("y", 1<<16-len(split)) + "USE `other`');\n"
	in := "/*!999999\\- enable the sandbox mode */ \n" +
		"CREATE DATABASE /*!32312 IF NOT EXISTS*/ `shop`;\n" +
		"USE `shop`;\n" +
		"SET @@SESSION.SQL_LOG_BIN= 0;\n" +
		"SET @@GLOBAL.GTID_PURGED=/*!80000 '+'*/ 'aaa:1-5,\nbbb:1-9';\n" +
		"CREATE TABLE `p` (a int);\n" + row +
		"/*!50003 SET sql_mode              = 'STRICT_TRANS_TABLES,NO_AUTO_CREATE_USER,NO_ENGINE_SUBSTITUTION' */ ;\n" +
		"/*!50013 DEFINER=`shop`@`localhost` SQL SECURITY DEFINER */\n" +
		"CREATE DEFINER=`shop`@`%` PROCEDURE `x`() SELECT 1;\n" +
		"SELECT 1"
	want := "CREATE TABLE `p` (a int);\n" + row +
		"/*!50003 SET sql_mode              = 'STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION' */ ;\n" +
		"/*!50013  SQL SECURITY DEFINER */\n" +
		"CREATE  PROCEDURE `x`() SELECT 1;\n" +
		"SELECT 1"
	got, err := io.ReadAll(CleanSQL(strings.NewReader(in)))
	if err != nil || string(got) != want {
		t.Fatalf("%v\n%.600q", err, strings.ReplaceAll(string(got), strings.Repeat("x", 200_000), "…"))
	}
}

func TestValidFile(t *testing.T) {
	for n, ok := range map[string]bool{"cpmove-shop.tar.gz": true, "backup-1.2.2026_10-00-00_shop.tar": true, "a.tgz": true,
		"": false, "../a.tar": false, "a/b.tar": false, "-a.tar": false, ".a.tar": false, "a.zip": false, "a.tar\n": false} {
		if ValidFile(n) != ok {
			t.Errorf("%q: %v", n, !ok)
		}
	}
}
