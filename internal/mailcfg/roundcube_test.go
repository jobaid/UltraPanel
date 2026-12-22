package mailcfg

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderRoundcube(t *testing.T) {
	ok := Roundcube{Host: "mail1.example.net", MasterPassword: strings.Repeat("ab", 24), DESKey: strings.Repeat("cd", 12),
		TokenDir: "/run/ultrapanel/webmail", DB: "/var/lib/roundcube/roundcube.db"}
	b, err := RenderRoundcube(ok)
	c := string(b)
	for _, want := range []string{"$config['imap_host'] = 'ssl://mail1.example.net:993';", "$config['smtp_host'] = 'tls://mail1.example.net:587';",
		"$config['imap_auth_cid'] = 'roundcube';", "$config['smtp_auth_cid'] = 'roundcube';", "$config['imap_auth_pw'] = '" + ok.MasterPassword + "';",
		"$config['plugins'] = ['ultrapanel_sso'];", "$config['ultrapanel_sso_dir'] = '/run/ultrapanel/webmail';",
		"$config['db_dsnw'] = 'sqlite:////var/lib/roundcube/roundcube.db?mode=0640';", "$config['des_key'] = '" + ok.DESKey + "';"} {
		if err != nil || !strings.Contains(c, want) {
			t.Errorf("config lacks %q (%v)", want, err)
		}
	}
	for _, bad := range []func(*Roundcube){
		func(r *Roundcube) { r.Host = "x';phpinfo();'" }, func(r *Roundcube) { r.MasterPassword = "a'b" + strings.Repeat("c", 30) },
		func(r *Roundcube) { r.DESKey = "short" }, func(r *Roundcube) { r.TokenDir = "relative" }, func(r *Roundcube) { r.DB = "/x/../'y" },
	} {
		r := ok
		bad(&r)
		if _, err := RenderRoundcube(r); err == nil {
			t.Errorf("accepted %+v", r)
		}
	}
}

// The plugin, run under PHP with stand-ins for Roundcube's classes: a token signs in once,
// within its minute, and every other login is refused.
func TestSSOPlugin(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("php not installed")
	}
	dir := t.TempDir()
	plugin := filepath.Join(dir, "ultrapanel_sso.php")
	os.WriteFile(plugin, SSOPlugin, 0o644)
	tokens := filepath.Join(dir, "tokens")
	os.Mkdir(tokens, 0o755)
	script := `<?php
class rcube_plugin { function add_hook($n, $f) {} }
class cfg { function get($k) { return $GLOBALS['dir']; } }
class rcmail { public $config; static function get_instance() { $r = new rcmail(); $r->config = new cfg(); return $r; } }
require $argv[1];
$GLOBALS['dir'] = $argv[2];
$tok = str_repeat('A', 43);
$now = 1000;
function put($t, $body) { file_put_contents($GLOBALS['dir'] . '/' . $t, $body); }
function check($what, $ok) { if (!$ok) { echo "FAIL $what\n"; exit(1); } }

put($tok, "info@example.com\n1060\n");
check('valid token', ultrapanel_sso::claim($GLOBALS['dir'], $tok, $now) === 'info@example.com');
check('used once', ultrapanel_sso::claim($GLOBALS['dir'], $tok, $now) === null);
put($tok, "info@example.com\n999\n");
check('expired', ultrapanel_sso::claim($GLOBALS['dir'], $tok, $now) === null && !file_exists($GLOBALS['dir'] . "/$tok"));
put($tok, "not an address\n1060\n");
check('bad address', ultrapanel_sso::claim($GLOBALS['dir'], $tok, $now) === null);
put('x', "info@example.com\n1060\n");
check('bad token', ultrapanel_sso::claim($GLOBALS['dir'], '../tokens/x', $now) === null && ultrapanel_sso::claim($GLOBALS['dir'], 'x', $now) === null);

// The login form (no token) is refused.
$p = new ultrapanel_sso();
$a = $p->authenticate(['user' => 'info@example.com', 'pass' => 'guess', 'cookiecheck' => true, 'valid' => false]);
check('form login refused', !empty($a['abort']) && empty($a['valid']));
// A token turns the request into the login and signs in as its mailbox.
put($tok, "sales@example.com\n" . (time() + 60) . "\n");
$_GET['ultrapanel_sso'] = $tok;
$s = $p->startup(['task' => 'login', 'action' => '']);
$a = $p->authenticate(['user' => 'someone@else.com', 'pass' => '', 'cookiecheck' => true, 'valid' => false]);
check('token login', $s['action'] === 'login' && $a['user'] === 'sales@example.com' && empty($a['abort']) && $a['valid'] === true && $a['cookiecheck'] === false);
// Outside the login task a token does nothing.
put($tok, "sales@example.com\n" . (time() + 60) . "\n");
$q = new ultrapanel_sso();
$s = $q->startup(['task' => 'mail', 'action' => 'show']);
check('other task', $s['action'] === 'show' && file_exists($GLOBALS['dir'] . "/$tok"));
echo "ok\n";
`
	test := filepath.Join(dir, "test.php")
	os.WriteFile(test, []byte(script), 0o644)
	out, err := exec.Command(php, test, plugin, tokens).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("%v\n%s", err, out)
	}
}
