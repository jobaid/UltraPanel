package mailcfg

import (
	_ "embed"
	"fmt"
	"regexp"

	"github.com/jobaid/UltraPanel/internal/webstack"
)

// SSOPlugin is Roundcube's plugins/ultrapanel_sso/ultrapanel_sso.php.
//
//go:embed ultrapanel_sso.php
var SSOPlugin []byte

// MasterUser is the Dovecot master login Roundcube uses on behalf of a mailbox.
const MasterUser = "roundcube"

// Roundcube is what config.inc.php needs. Host is the mail node's name (its certificate's).
type Roundcube struct {
	Host, MasterPassword, DESKey, TokenDir, DB string
}

var (
	reSecret = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)
	rePath   = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)
)

// RenderRoundcube is config.inc.php. IMAP and SMTP sign in as the master user with the
// mailbox as authorization ID, so the mailbox's password is never needed; the plugin
// refuses every login that isn't a token from the panel.
func RenderRoundcube(c Roundcube) ([]byte, error) {
	if !webstack.ValidDomain(c.Host) || !reSecret.MatchString(c.MasterPassword) || len(c.DESKey) != 24 || !reSecret.MatchString(c.DESKey) ||
		!rePath.MatchString(c.TokenDir) || !rePath.MatchString(c.DB) {
		return nil, Error("roundcube settings")
	}
	return fmt.Appendf(nil, `<?php
// Written by panel-agent. Changes here are lost.
$config = [];
$config['db_dsnw'] = 'sqlite:///%[5]s?mode=0640';
$config['imap_host'] = 'ssl://%[1]s:993';
$config['imap_auth_type'] = 'PLAIN';
$config['imap_auth_cid'] = '%[6]s';
$config['imap_auth_pw'] = '%[2]s';
$config['smtp_host'] = 'tls://%[1]s:587';
$config['smtp_auth_type'] = 'PLAIN';
$config['smtp_auth_cid'] = '%[6]s';
$config['smtp_auth_pw'] = '%[2]s';
$config['des_key'] = '%[3]s';
$config['plugins'] = ['ultrapanel_sso'];
$config['ultrapanel_sso_dir'] = '%[4]s';
$config['product_name'] = 'Webmail';
$config['login_autocomplete'] = 0;
$config['force_https'] = true;
$config['session_lifetime'] = 30;
`, c.Host, c.MasterPassword, c.DESKey, c.TokenDir, c.DB, MasterUser), nil
}
