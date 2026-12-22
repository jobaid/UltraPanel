package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/jobaid/UltraPanel/gen/ultrapanel/agent/v1"
	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/mailcfg"
	"github.com/jobaid/UltraPanel/internal/webstack"
)

const (
	kindMailDomain = "mail_domain"
	kindMailbox    = "mailbox"
	kindMailAlias  = "mail_alias"
)

// MailReconciler serves the panel's mail domains on a mail node (ADR-003). Postfix and
// Dovecot read files, not a database: the agent renders every lookup table and the
// Dovecot passwd-file from the specs it holds, so mail keeps flowing while the master
// is down. Postfix and Dovecot notice changed tables by themselves; no reload is needed.
type MailReconciler struct {
	Dir     string // Postfix tables and the Dovecot passwd-file, e.g. /etc/ultrapanel/mail
	DKIMDir string // one private key per domain and selector, read by Rspamd
	// RspamdDir is Rspamd's local.d; ValkeyConf is valkey.conf (its ACL file goes beside
	// it); RoundcubeDir is Roundcube's install folder; StateDir keeps the secrets this node
	// makes (Valkey's password, Roundcube's master password and key), root only.
	RspamdDir, ValkeyConf, RoundcubeDir, StateDir string
	// Host is this node's name: Roundcube reaches IMAP and SMTP by it (the certificate's).
	Host   string
	Runner Runner
	FS     HostFS
	Specs  *SpecStore
	DryRun bool

	mu sync.Mutex // node-wide: every table lists every domain
}

type mailState struct {
	domains map[string]*agentv1.MailDomainSpec
	boxes   map[string]*agentv1.MailboxSpec
	aliases map[string]*agentv1.MailAliasSpec
}

func loadSpecs[T proto.Message](s *SpecStore, kind string, mk func() T) (map[string]T, error) {
	ids, err := s.IDs(kind)
	if err != nil {
		return nil, err
	}
	out := map[string]T{}
	for _, id := range ids {
		m := mk()
		if ok, err := s.Get(kind, id, m); err != nil || !ok {
			return nil, fmt.Errorf("read stored %s %s: %v", kind, id, err)
		}
		out[id] = m
	}
	return out, nil
}

func (r *MailReconciler) load() (st mailState, err error) {
	if st.domains, err = loadSpecs(r.Specs, kindMailDomain, func() *agentv1.MailDomainSpec { return &agentv1.MailDomainSpec{} }); err != nil {
		return st, err
	}
	if st.boxes, err = loadSpecs(r.Specs, kindMailbox, func() *agentv1.MailboxSpec { return &agentv1.MailboxSpec{} }); err != nil {
		return st, err
	}
	st.aliases, err = loadSpecs(r.Specs, kindMailAlias, func() *agentv1.MailAliasSpec { return &agentv1.MailAliasSpec{} })
	return st, err
}

func (st mailState) hasDomain(d string) bool {
	for _, x := range st.domains {
		if x.GetDomain() == d {
			return true
		}
	}
	return false
}

func domainOf(addr string) string { _, d, _ := strings.Cut(addr, "@"); return d }

func (st mailState) domain(name string) *agentv1.MailDomainSpec {
	for _, x := range st.domains {
		if x.GetDomain() == name {
			return x
		}
	}
	return nil
}

func (r *MailReconciler) run(ctx context.Context, argv ...string) error {
	if _, err := r.Runner.Run(ctx, argv); err != nil && !errors.Is(err, ErrDryRun) {
		return err
	}
	return nil
}

// write renders every table from st, builds Postfix's lmdb files, and gives Rspamd the
// signing domains and send caps.
func (r *MailReconciler) write(ctx context.Context, st mailState) error {
	var domains []string
	var boxes, logins []mailcfg.Mailbox // logins: relay logins, which sign in but have no mail
	selectors, relays, caps := map[string]string{}, map[string]string{}, map[string]int{}
	for _, d := range st.domains {
		domains = append(domains, d.GetDomain())
		if !d.GetSuspended() {
			selectors[d.GetDomain()] = d.GetDkimSelector()
		}
		// The account's website relay login (one per account, on each of its domains).
		if u := d.GetRelayUser(); u != "" {
			relays[d.GetDomain()] = u
			if !slices.ContainsFunc(logins, func(m mailcfg.Mailbox) bool { return m.Address == u }) {
				logins = append(logins, mailcfg.Mailbox{Address: u, Hash: d.GetRelayPasswordHash(), QuotaMB: 1, Disabled: d.GetSuspended()})
				if !d.GetSuspended() {
					caps[u] = int(d.GetMaxHourlyEmail())
				}
			}
		}
	}
	for _, b := range st.boxes {
		d := st.domain(domainOf(b.GetAddress()))
		if d == nil {
			continue
		}
		m := mailcfg.Mailbox{Address: b.GetAddress(), Hash: b.GetPasswordHash(), QuotaMB: int64(b.GetQuotaBytes() >> 20),
			Disabled: b.GetSuspended() || d.GetSuspended()}
		boxes = append(boxes, m)
		if !m.Disabled {
			caps[m.Address] = int(d.GetMaxHourlyEmail())
		}
	}
	var aliases []mailcfg.Alias
	for _, a := range st.aliases {
		if st.hasDomain(domainOf(a.GetSource())) {
			aliases = append(aliases, mailcfg.Alias{Source: a.GetSource(), Destinations: a.GetDestinations()})
		}
	}
	tables := []struct {
		name string
		data []byte
	}{{"domains", mailcfg.RenderDomains(domains)}, {"mailboxes", mailcfg.RenderMailboxes(boxes)}, {"aliases", mailcfg.RenderAliases(aliases)},
		{"senders", mailcfg.RenderSenders(boxes, relays)}}
	// Hashes only, but still: readable by root and the dovecot group (the folder is setgid).
	if err := r.FS.WriteFile(path.Join(r.Dir, "passwd"), mailcfg.RenderPasswd(append(logins, boxes...)), 0o640); err != nil {
		return err
	}
	for _, t := range tables {
		file := path.Join(r.Dir, t.name)
		if err := r.FS.WriteFile(file, t.data, 0o644); err != nil {
			return err
		}
		_, err := r.Runner.Run(ctx, []string{"postmap", "lmdb:" + file})
		switch {
		case err == nil || errors.Is(err, ErrDryRun):
		case errors.Is(err, exec.ErrNotFound):
			return errors.New("postmap not found: is Postfix installed?")
		default:
			return fmt.Errorf("postmap %s: %w", t.name, err)
		}
	}
	selectorMap := path.Join(r.RspamdDir, "ultrapanel_selectors.map")
	return r.rspamd(ctx, map[string][]byte{
		path.Join(r.RspamdDir, "dkim_signing.conf"): mailcfg.RenderDKIMSigning(r.DKIMDir, selectorMap),
		selectorMap:                              mailcfg.RenderSelectors(selectors),
		path.Join(r.RspamdDir, "ratelimit.conf"): mailcfg.RenderRatelimit(caps),
	}, 0o644)
}

// rspamd writes Rspamd files that changed, checks the whole configuration, and reloads
// Rspamd. If the check fails, the old files come back: a bad file must never be what
// Rspamd loads at its next start.
func (r *MailReconciler) rspamd(ctx context.Context, files map[string][]byte, mode fs.FileMode) error {
	old := map[string][]byte{}
	for p, b := range files {
		prev, err := r.FS.ReadFile(p)
		if err == nil && bytes.Equal(prev, b) {
			continue
		}
		old[p] = prev // nil: there was none
		if err := r.FS.WriteFile(p, b, mode); err != nil {
			return err
		}
	}
	if len(old) == 0 {
		return nil
	}
	out, err := r.Runner.Run(ctx, []string{"rspamadm", "configtest"})
	if err != nil && !errors.Is(err, ErrDryRun) {
		for p, prev := range old {
			if prev == nil {
				_ = r.FS.RemoveAll(p)
			} else {
				_ = r.FS.WriteFile(p, prev, mode)
			}
		}
		if errors.Is(err, exec.ErrNotFound) {
			return errors.New("rspamadm not found: is Rspamd installed?")
		}
		return fmt.Errorf("rspamd refused the configuration: %s", out)
	}
	return r.run(ctx, "systemctl", "reload", "rspamd")
}

// services sets up Valkey for Rspamd (ADR-012): a password made once and kept root-only,
// Valkey's configuration and ACL, and Rspamd's connection to it.
func (r *MailReconciler) services(ctx context.Context) error {
	password, _, err := r.secret("valkey.password", 24)
	if err != nil {
		return err
	}
	acl := path.Join(path.Dir(r.ValkeyConf), "users.acl")
	changed := false
	// No password in either file (the ACL holds its hash), so Valkey can read them.
	for p, b := range map[string][]byte{r.ValkeyConf: mailcfg.RenderValkey(acl, 256), acl: mailcfg.RenderValkeyACL(password)} {
		if prev, err := r.FS.ReadFile(p); err == nil && bytes.Equal(prev, b) {
			continue
		}
		if err := r.FS.WriteFile(p, b, 0o644); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		if err := r.run(ctx, "systemctl", "restart", "valkey"); err != nil {
			return fmt.Errorf("restart valkey: %w", err)
		}
	}
	return r.rspamd(ctx, map[string][]byte{path.Join(r.RspamdDir, "redis.conf"): mailcfg.RenderRspamdRedis(password)}, 0o600)
}

// Init creates the folders with the groups that must read them, and empty tables so
// Postfix and Dovecot can start before the first domain arrives.
func (r *MailReconciler) Init(ctx context.Context) error {
	for _, d := range [][2]string{{r.Dir, "dovecot"}, {r.DKIMDir, "_rspamd"}} {
		if _, err := r.Runner.Run(ctx, []string{"install", "-d", "-m", "2750", "-g", d[1], d[0]}); err != nil && !errors.Is(err, ErrDryRun) {
			return fmt.Errorf("create %s (group %s): %w", d[0], d[1], err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.services(ctx); err != nil {
		return err
	}
	if err := r.webmail(ctx); err != nil {
		return err
	}
	st, err := r.load()
	if err != nil {
		return err
	}
	return r.write(ctx, st)
}

// secret returns a random hex secret kept in StateDir (n bytes, 2n characters), making it
// the first time (made = true).
func (r *MailReconciler) secret(name string, n int) (s string, made bool, err error) {
	file := path.Join(r.StateDir, name)
	if b, err := r.FS.ReadFile(file); err == nil && len(bytes.TrimSpace(b)) == 2*n {
		return string(bytes.TrimSpace(b)), false, nil
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", false, err
	}
	s = hex.EncodeToString(b)
	return s, true, r.FS.WriteFile(file, []byte(s), 0o600)
}

// Webmail paths: one-time tokens live on tmpfs, readable by Roundcube's PHP user (group
// roundcube), and Roundcube keeps its SQLite database in roundcubeData.
const (
	webmailTokens = "/run/ultrapanel/webmail"
	roundcubeData = "/var/lib/roundcube"
)

// webmail sets up Roundcube (ADR-022): the Dovecot master login it signs in with, its
// configuration and the sign-in plugin.
func (r *MailReconciler) webmail(ctx context.Context) error {
	for _, argv := range [][]string{
		{"install", "-d", "-m", "2770", "-g", "roundcube", webmailTokens},
		{"install", "-d", "-m", "0750", "-o", "roundcube", "-g", "roundcube", roundcubeData},
	} {
		if err := r.run(ctx, argv...); err != nil {
			return fmt.Errorf("webmail: %w", err)
		}
	}
	pw, made, err := r.secret("webmail.password", 24)
	if err != nil {
		return err
	}
	desKey, _, err := r.secret("webmail.des_key", 12)
	if err != nil {
		return err
	}
	// Dovecot rereads the file when it changes.
	masters := path.Join(r.Dir, "masters")
	if made || !r.FS.Exists(masters) {
		hash, err := auth.HashMailPassword(pw)
		if err != nil {
			return err
		}
		if err := r.FS.WriteFile(masters, mailcfg.RenderPasswd([]mailcfg.Mailbox{{Address: mailcfg.MasterUser, Hash: hash}}), 0o640); err != nil {
			return err
		}
	}
	conf, err := mailcfg.RenderRoundcube(mailcfg.Roundcube{Host: r.Host, MasterPassword: pw, DESKey: desKey, TokenDir: webmailTokens,
		DB: roundcubeData + "/roundcube.db"})
	if err != nil {
		return fmt.Errorf("%w (host %q)", err, r.Host)
	}
	confFile := path.Join(r.RoundcubeDir, "config/config.inc.php")
	if prev, err := r.FS.ReadFile(confFile); err != nil || !bytes.Equal(prev, conf) {
		// It holds the master password: root and Roundcube's PHP user only.
		if err := r.FS.WriteFile(confFile, conf, 0o640); err != nil {
			return err
		}
		if err := r.run(ctx, "chgrp", "roundcube", confFile); err != nil {
			return err
		}
	}
	return r.FS.WriteFile(path.Join(r.RoundcubeDir, "plugins/ultrapanel_sso/ultrapanel_sso.php"), mailcfg.SSOPlugin, 0o644)
}

// Errors of WebmailLogin.
var (
	ErrNoMailbox       = errors.New("no such mailbox on this node")
	ErrMailboxDisabled = errors.New("the mailbox's account is suspended")
)

// WebmailLogin writes a one-time sign-in for a mailbox of this node, valid for a minute,
// and returns its token. The plugin removes the file when it is used.
// ponytail: unused tokens stay until the next reboot (tmpfs, ~100 bytes each); sweep them
// if links are often left unopened.
func (r *MailReconciler) WebmailLogin(address string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := r.load()
	if err != nil {
		return "", err
	}
	for _, b := range st.boxes {
		d := st.domain(domainOf(address))
		if b.GetAddress() != address || d == nil {
			continue
		}
		if b.GetSuspended() || d.GetSuspended() {
			return "", ErrMailboxDisabled
		}
		t := make([]byte, 32)
		if _, err := rand.Read(t); err != nil {
			return "", err
		}
		token := base64.RawURLEncoding.EncodeToString(t)
		body := fmt.Sprintf("%s\n%d\n", address, time.Now().Add(time.Minute).Unix())
		return token, r.FS.WriteFile(path.Join(webmailTokens, token), []byte(body), 0o640)
	}
	return "", ErrNoMailbox
}

func (r *MailReconciler) keyFile(domain, selector string) string {
	return path.Join(r.DKIMDir, domain+"."+selector+".key")
}

// dkimKey returns the domain's public key (base64 DER), making the key pair the first time.
// The private key never leaves this node.
func (r *MailReconciler) dkimKey(domain, selector string) (string, error) {
	file := r.keyFile(domain, selector)
	var key *rsa.PrivateKey
	if b, err := r.FS.ReadFile(file); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return "", fmt.Errorf("%s is not a PEM key", file)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return "", fmt.Errorf("%s: %w", file, err)
		}
		var ok bool
		if key, ok = k.(*rsa.PrivateKey); !ok {
			return "", fmt.Errorf("%s is not an RSA key", file)
		}
	} else {
		if key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			return "", err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return "", err
		}
		if err := r.FS.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o640); err != nil {
			return "", err
		}
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// ApplyDomain converges one mail domain. Its conditions carry the DKIM public key
// (type DKIMKey), which the panel publishes in DNS.
func (r *MailReconciler) ApplyDomain(ctx context.Context, id string, spec *agentv1.MailDomainSpec, deleted bool) ([]*agentv1.Condition, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := r.load()
	if err != nil {
		return nil, err
	}
	if deleted {
		old, had := st.domains[id]
		delete(st.domains, id)
		if err := r.write(ctx, st); err != nil {
			return nil, err
		}
		if had && webstack.ValidDomain(old.GetDomain()) && mailcfg.ValidSelector(old.GetDkimSelector()) {
			if err := r.FS.RemoveAll(r.keyFile(old.GetDomain(), old.GetDkimSelector())); err != nil {
				return nil, err
			}
		}
		if err := r.Specs.Delete(kindMailDomain, id); err != nil {
			return nil, err
		}
		return []*agentv1.Condition{r.ready("Removed", "mail domain removed from this node")}, nil
	}
	d, sel := spec.GetDomain(), spec.GetDkimSelector()
	if !webstack.ValidDomain(d) || d != strings.ToLower(d) || !mailcfg.ValidSelector(sel) {
		return nil, fmt.Errorf("%w: bad domain %q or selector %q", ErrInvalidSpec, d, sel)
	}
	if u, h := spec.GetRelayUser(), spec.GetRelayPasswordHash(); (u != "" || h != "") && (!mailcfg.ValidRelayUser(u) || !mailcfg.ValidHash(h)) {
		return nil, fmt.Errorf("%w: bad relay login %q", ErrInvalidSpec, u)
	}
	for oid, x := range st.domains {
		if oid != id && x.GetDomain() == d {
			return nil, fmt.Errorf("%w: another mail domain on this node is already %s", ErrInvalidSpec, d)
		}
	}
	key, err := r.dkimKey(d, sel)
	if err != nil {
		return nil, err
	}
	st.domains[id] = spec
	if err := r.write(ctx, st); err != nil {
		return nil, err
	}
	if err := r.Specs.Put(kindMailDomain, id, spec); err != nil {
		return nil, err
	}
	return []*agentv1.Condition{r.ready("Applied", "accepting mail for "+d), cond("DKIMKey", true, "KeyReady", key)}, nil
}

func (r *MailReconciler) ApplyMailbox(ctx context.Context, id string, spec *agentv1.MailboxSpec, deleted bool) ([]*agentv1.Condition, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := r.load()
	if err != nil {
		return nil, err
	}
	if deleted {
		delete(st.boxes, id)
		if err := r.write(ctx, st); err != nil {
			return nil, err
		}
		if err := r.Specs.Delete(kindMailbox, id); err != nil {
			return nil, err
		}
		return []*agentv1.Condition{r.ready("Removed", "mailbox removed (stored mail stays on disk)")}, nil
	}
	m := mailcfg.Mailbox{Address: spec.GetAddress(), Hash: spec.GetPasswordHash(), QuotaMB: int64(spec.GetQuotaBytes() >> 20)}
	if err := mailcfg.CheckMailbox(m); err != nil {
		return nil, fmt.Errorf("%w: mailbox: %v", ErrInvalidSpec, err)
	}
	if spec.GetQuotaBytes()%(1<<20) != 0 {
		return nil, fmt.Errorf("%w: mailbox quota must be whole MB", ErrInvalidSpec)
	}
	for oid, x := range st.boxes {
		if oid != id && x.GetAddress() == m.Address {
			return nil, fmt.Errorf("%w: another mailbox on this node is already %s", ErrInvalidSpec, m.Address)
		}
	}
	if !st.hasDomain(domainOf(m.Address)) {
		// Transient: the domain's own change is on its way.
		return nil, fmt.Errorf("mail domain %s isn't on this node yet", domainOf(m.Address))
	}
	st.boxes[id] = spec
	if err := r.write(ctx, st); err != nil {
		return nil, err
	}
	if err := r.Specs.Put(kindMailbox, id, spec); err != nil {
		return nil, err
	}
	return []*agentv1.Condition{r.ready("Applied", m.Address)}, nil
}

func (r *MailReconciler) ApplyAlias(ctx context.Context, id string, spec *agentv1.MailAliasSpec, deleted bool) ([]*agentv1.Condition, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := r.load()
	if err != nil {
		return nil, err
	}
	if deleted {
		delete(st.aliases, id)
		if err := r.write(ctx, st); err != nil {
			return nil, err
		}
		if err := r.Specs.Delete(kindMailAlias, id); err != nil {
			return nil, err
		}
		return []*agentv1.Condition{r.ready("Removed", "alias removed")}, nil
	}
	a := mailcfg.Alias{Source: spec.GetSource(), Destinations: spec.GetDestinations()}
	if err := mailcfg.CheckAlias(a); err != nil {
		return nil, fmt.Errorf("%w: alias: %v", ErrInvalidSpec, err)
	}
	for oid, x := range st.aliases {
		if oid != id && x.GetSource() == a.Source {
			return nil, fmt.Errorf("%w: another alias on this node is already %s", ErrInvalidSpec, a.Source)
		}
	}
	if !st.hasDomain(domainOf(a.Source)) {
		return nil, fmt.Errorf("mail domain %s isn't on this node yet", domainOf(a.Source))
	}
	st.aliases[id] = spec
	if err := r.write(ctx, st); err != nil {
		return nil, err
	}
	if err := r.Specs.Put(kindMailAlias, id, spec); err != nil {
		return nil, err
	}
	return []*agentv1.Condition{r.ready("Applied", a.Source)}, nil
}

func (r *MailReconciler) ready(reason, msg string) *agentv1.Condition {
	if r.DryRun {
		reason, msg = "DryRun", msg+" (dry run: rendered and logged, Postfix and Dovecot not touched)"
	}
	return cond("Ready", true, reason, msg)
}
