// Package web is panel-api's server-rendered UI (Go html/template + HTMX, ADR-005).
//
// Security model for this package:
//   - Sessions: opaque random token in an HttpOnly, SameSite=Strict cookie; only its
//     SHA-256 is stored (UNLOGGED sessions table).
//   - CSRF, two layers: net/http CrossOriginProtection (Sec-Fetch-Site / Origin) on every
//     request, and a per-session synchronizer token on every authenticated POST.
//   - Output: html/template contextual auto-escaping; strict CSP; no inline scripts.
//   - Login: Argon2id, per-IP and per-username fixed-window rate limits, timing-equalized
//     for unknown usernames, generic error message. Or a passkey (see passkeys.go).
package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/jobaid/UltraPanel/internal/oauthdest"
	"github.com/jobaid/UltraPanel/internal/paneldb"
	"github.com/jobaid/UltraPanel/internal/secretbox"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

type Options struct {
	// JoinToken wraps a join-token secret with the CA fingerprint (enroll.FormatToken).
	JoinToken func(secret string) string
	// PublicURL is how nodes reach this master; shown in the enroll command.
	PublicURL string
	// UIURL is the address admins open; passkeys are bound to its host name.
	UIURL string
	// Secrets seals database passwords on their way to a node.
	Secrets *secretbox.Box
	// Webmail asks a mail node for a one-time webmail sign-in (nodes.Manager.WebmailLogin).
	Webmail func(ctx context.Context, nodeID, address string) (token string, err error)
	// PurgeCache clears cached pages of an account on its node (nodes.Manager.PurgeCache).
	PurgeCache purgeFunc
	// OAuth are the Google Drive and OneDrive clients for backup destinations, by id.
	OAuth map[string]oauthdest.Provider
	// Nameservers are the NS records of new DNS zones (ULTRAPANEL_NAMESERVERS).
	Nameservers     []string
	CookieSecure    bool
	SessionIdle     time.Duration
	SessionAbsolute time.Duration
	Logger          *slog.Logger
}

type Server struct {
	db    *paneldb.DB
	opt   Options
	pages map[string]*template.Template
	// wa is nil when passkeys can't work at UIURL; passkeysOff then says why.
	wa          *webauthn.WebAuthn
	passkeysOff string
}

func New(db *paneldb.DB, opt Options) (*Server, error) {
	if opt.SessionIdle == 0 {
		opt.SessionIdle = 30 * time.Minute
	}
	if opt.SessionAbsolute == 0 {
		opt.SessionAbsolute = 12 * time.Hour
	}
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.JoinToken == nil {
		opt.JoinToken = func(s string) string { return s }
	}
	pages, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	if opt.UIURL == "" {
		opt.UIURL = opt.PublicURL
	}
	wa, off, err := newRelyingParty(opt.UIURL)
	if err != nil {
		return nil, err
	}
	if off != "" {
		opt.Logger.Warn("passkey sign-in is off", "reason", off)
	}
	return &Server{db: db, opt: opt, pages: pages, wa: wa, passkeysOff: off}, nil
}

// Handler returns the UI routes wrapped in cross-origin protection. Mount it at "/".
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServerFS(static))))

	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginSubmit)
	mux.HandleFunc("GET /login/link/{token}", s.loginLinkPage)
	mux.HandleFunc("POST /login/link", s.loginLinkSubmit)
	mux.HandleFunc("POST /login/passkey/options", s.passkeyLoginOptions)
	mux.HandleFunc("POST /login/passkey", s.passkeyLogin)
	mux.Handle("POST /logout", s.signedIn(s.logout))
	mux.HandleFunc("GET /backups/oauth/callback", s.oauthCallback) // public: see oauth.go

	mux.Handle("GET /{$}", s.admin(s.dashboard))
	mux.Handle("GET /nodes", s.admin(s.nodesPage))
	mux.Handle("POST /nodes", s.admin(s.nodesCreate))
	mux.Handle("POST /nodes/addresses", s.admin(s.nodesAddresses))
	mux.Handle("GET /plans", s.admin(s.plansPage))
	mux.Handle("POST /plans", s.admin(s.plansCreate))
	mux.Handle("GET /plans/{id}", s.admin(s.planPage))
	mux.Handle("POST /plans/{id}", s.admin(s.planUpdate))
	mux.Handle("POST /feature-sets", s.admin(s.featureSetsCreate))
	mux.Handle("GET /feature-sets/{id}", s.admin(s.featureSetPage))
	mux.Handle("POST /feature-sets/{id}", s.admin(s.featureSetUpdate))
	mux.Handle("GET /accounts", s.admin(s.accountsPage))
	mux.Handle("POST /accounts", s.admin(s.accountsCreate))
	mux.Handle("GET /accounts/{id}", s.admin(s.accountPage))
	mux.Handle("POST /accounts/{id}/suspend", s.admin(s.accountSuspend))
	mux.Handle("POST /accounts/{id}/unsuspend", s.admin(s.accountUnsuspend))
	mux.Handle("POST /accounts/{id}/plan", s.admin(s.accountPlan))
	mux.Handle("POST /accounts/{id}/password", s.admin(s.accountPassword))
	mux.Handle("POST /accounts/{id}/terminate", s.admin(s.accountTerminate))
	mux.Handle("POST /accounts/{id}/move", s.admin(s.accountMove))
	mux.Handle("POST /accounts/{id}/imports", s.admin(s.importStart))
	mux.Handle("POST /accounts/{id}/imports/{import}/confirm", s.admin(s.importConfirm))
	mux.Handle("POST /accounts/{id}/imports/{import}/retry", s.admin(s.importRetry))
	mux.Handle("POST /accounts/{id}/imports/{import}/discard", s.admin(s.importDiscard))
	mux.Handle("GET /audit", s.admin(s.auditPage))
	mux.Handle("GET /sites", s.admin(s.sitesPage))
	mux.Handle("POST /sites", s.admin(s.sitesCreate))
	mux.Handle("POST /sites/{id}/delete", s.admin(s.sitesDelete))
	mux.Handle("POST /sites/{id}/cache", s.admin(s.siteCache))
	mux.Handle("POST /sites/{id}/firewall", s.admin(s.siteFirewall))
	mux.Handle("GET /sites/{id}/rules", s.admin(s.rulesPage))
	mux.Handle("POST /sites/{id}/rules", s.admin(s.rulesSave))
	mux.Handle("GET /accounts/{id}/web", s.admin(s.webPage))
	mux.Handle("POST /accounts/{id}/web/server", s.admin(s.webServer))
	mux.Handle("POST /accounts/{id}/web/varnish", s.admin(s.webVarnish))
	mux.Handle("POST /accounts/{id}/web/redis", s.admin(s.webRedis))
	mux.Handle("POST /accounts/{id}/web/purge", s.admin(s.webPurge))
	mux.Handle("GET /databases", s.admin(s.databasesPage))
	mux.Handle("POST /databases", s.admin(s.databasesCreate))
	mux.Handle("POST /databases/{id}/delete", s.admin(s.databasesDelete))
	mux.Handle("POST /databases/users", s.admin(s.databaseUsersCreate))
	mux.Handle("POST /databases/users/{id}/password", s.admin(s.databaseUsersPassword))
	mux.Handle("POST /databases/users/{id}/delete", s.admin(s.databaseUsersDelete))
	mux.Handle("GET /dns", s.admin(s.dnsPage))
	mux.Handle("POST /dns", s.admin(s.dnsCreate))
	mux.Handle("GET /dns/{id}", s.admin(s.dnsZonePage))
	mux.Handle("POST /dns/{id}/delete", s.admin(s.dnsZoneDelete))
	mux.Handle("POST /dns/{id}/records", s.admin(s.dnsRecordCreate))
	mux.Handle("POST /dns/{id}/records/{rid}/delete", s.admin(s.dnsRecordDelete))
	mux.Handle("GET /backups", s.admin(s.backupsPage))
	mux.Handle("POST /backups/destinations", s.admin(s.destinationCreate))
	mux.Handle("POST /backups/destinations/{id}/delete", s.admin(s.destinationDelete))
	mux.Handle("POST /backups/policy", s.admin(s.backupPolicySave))
	mux.Handle("POST /backups/run", s.admin(s.backupNow))
	mux.Handle("POST /backups/oauth/start", s.admin(s.oauthStart))
	mux.Handle("GET /backups/oauth/finish", s.signedIn(s.oauthFinish)) // admins and customers: see oauth.go
	mux.Handle("GET /backups/runs/{id}/restore", s.admin(s.restorePage))
	mux.Handle("POST /backups/runs/{id}/restore", s.admin(s.restoreRequest))
	mux.Handle("GET /mail", s.admin(s.mailPage))
	mux.Handle("POST /mail", s.admin(s.mailCreate))
	mux.Handle("GET /mail/{id}", s.admin(s.mailDomainPage))
	mux.Handle("POST /mail/{id}/delete", s.admin(s.mailDomainDelete))
	mux.Handle("POST /mail/{id}/mailboxes", s.admin(s.mailboxCreate))
	mux.Handle("POST /mail/{id}/mailboxes/{mid}/password", s.admin(s.mailboxPassword))
	mux.Handle("POST /mail/{id}/mailboxes/{mid}/webmail", s.admin(s.mailboxWebmail))
	mux.Handle("POST /mail/{id}/mailboxes/{mid}/delete", s.admin(s.mailboxDelete))
	mux.Handle("POST /mail/{id}/aliases", s.admin(s.aliasCreate))
	mux.Handle("POST /mail/{id}/aliases/{aid}/delete", s.admin(s.aliasDelete))
	mux.Handle("GET /security", s.admin(s.securityPage))
	mux.Handle("POST /security/passkeys/options", s.admin(s.passkeyRegisterOptions))
	mux.Handle("POST /security/passkeys", s.admin(s.passkeyRegister))
	mux.Handle("POST /security/passkeys/{id}/delete", s.admin(s.passkeyDelete))
	mux.Handle("POST /security/password/disable", s.admin(s.passwordDisable))
	mux.Handle("POST /security/password", s.admin(s.passwordReset))
	mux.Handle("GET /billing", s.admin(s.billingPage))
	mux.Handle("POST /billing", s.admin(s.billingCreate))
	mux.Handle("POST /billing/{id}", s.admin(s.billingUpdate))
	mux.Handle("POST /billing/{id}/rotate", s.admin(s.billingRotate))
	mux.Handle("POST /security/tokens", s.admin(s.tokensCreate))
	mux.Handle("POST /security/tokens/{id}/revoke", s.admin(s.tokenRevoke))
	mux.Handle("GET /resellers", s.admin(s.resellersPage))
	mux.Handle("POST /resellers", s.admin(s.resellersCreate))
	mux.Handle("GET /resellers/{id}", s.admin(s.resellerPage))
	mux.Handle("POST /resellers/{id}/package", s.admin(s.resellerSetPackage))
	mux.Handle("POST /resellers/{id}/status", s.admin(s.resellerSetStatus))
	mux.Handle("POST /resellers/{id}/password", s.admin(s.resellerPassword))
	mux.Handle("POST /reseller-packages", s.admin(s.packagesCreate))
	mux.Handle("GET /reseller-packages/{id}", s.admin(s.packagePage))
	mux.Handle("POST /reseller-packages/{id}", s.admin(s.packageUpdate))

	// Reseller area: the admin's account, site and database pages, limited to the
	// reseller's own accounts (OnlyReseller) and their package.
	mux.Handle("GET /r", s.reseller(s.resellerHome))
	mux.Handle("GET /r/accounts", s.reseller(s.accountsPage))
	mux.Handle("POST /r/accounts", s.reseller(s.accountsCreate))
	mux.Handle("GET /r/accounts/{id}", s.reseller(s.accountPage))
	mux.Handle("POST /r/accounts/{id}/suspend", s.reseller(s.accountSuspend))
	mux.Handle("POST /r/accounts/{id}/unsuspend", s.reseller(s.accountUnsuspend))
	mux.Handle("POST /r/accounts/{id}/plan", s.reseller(s.accountPlan))
	mux.Handle("POST /r/accounts/{id}/password", s.reseller(s.accountPassword))
	mux.Handle("POST /r/accounts/{id}/terminate", s.reseller(s.accountTerminate))
	mux.Handle("GET /r/sites", s.reseller(s.sitesPage))
	mux.Handle("POST /r/sites", s.reseller(s.sitesCreate))
	mux.Handle("POST /r/sites/{id}/delete", s.reseller(s.sitesDelete))
	mux.Handle("POST /r/sites/{id}/cache", s.reseller(s.siteCache))
	mux.Handle("POST /r/sites/{id}/firewall", s.reseller(s.siteFirewall))
	mux.Handle("GET /r/sites/{id}/rules", s.reseller(s.rulesPage))
	mux.Handle("POST /r/sites/{id}/rules", s.reseller(s.rulesSave))
	mux.Handle("GET /r/accounts/{id}/web", s.reseller(s.webPage))
	mux.Handle("POST /r/accounts/{id}/web/server", s.reseller(s.webServer))
	mux.Handle("POST /r/accounts/{id}/web/varnish", s.reseller(s.webVarnish))
	mux.Handle("POST /r/accounts/{id}/web/redis", s.reseller(s.webRedis))
	mux.Handle("POST /r/accounts/{id}/web/purge", s.reseller(s.webPurge))
	mux.Handle("GET /r/databases", s.reseller(s.databasesPage))
	mux.Handle("POST /r/databases", s.reseller(s.databasesCreate))
	mux.Handle("POST /r/databases/{id}/delete", s.reseller(s.databasesDelete))
	mux.Handle("POST /r/databases/users", s.reseller(s.databaseUsersCreate))
	mux.Handle("POST /r/databases/users/{id}/password", s.reseller(s.databaseUsersPassword))
	mux.Handle("POST /r/databases/users/{id}/delete", s.reseller(s.databaseUsersDelete))
	mux.Handle("GET /r/dns", s.reseller(s.dnsPage))
	mux.Handle("POST /r/dns", s.reseller(s.dnsCreate))
	mux.Handle("GET /r/dns/{id}", s.reseller(s.dnsZonePage))
	mux.Handle("POST /r/dns/{id}/delete", s.reseller(s.dnsZoneDelete))
	mux.Handle("POST /r/dns/{id}/records", s.reseller(s.dnsRecordCreate))
	mux.Handle("POST /r/dns/{id}/records/{rid}/delete", s.reseller(s.dnsRecordDelete))
	mux.Handle("GET /r/mail", s.reseller(s.mailPage))
	mux.Handle("POST /r/mail", s.reseller(s.mailCreate))
	mux.Handle("GET /r/mail/{id}", s.reseller(s.mailDomainPage))
	mux.Handle("POST /r/mail/{id}/delete", s.reseller(s.mailDomainDelete))
	mux.Handle("POST /r/mail/{id}/mailboxes", s.reseller(s.mailboxCreate))
	mux.Handle("POST /r/mail/{id}/mailboxes/{mid}/password", s.reseller(s.mailboxPassword))
	mux.Handle("POST /r/mail/{id}/mailboxes/{mid}/webmail", s.reseller(s.mailboxWebmail))
	mux.Handle("POST /r/mail/{id}/mailboxes/{mid}/delete", s.reseller(s.mailboxDelete))
	mux.Handle("POST /r/mail/{id}/aliases", s.reseller(s.aliasCreate))
	mux.Handle("POST /r/mail/{id}/aliases/{aid}/delete", s.reseller(s.aliasDelete))
	mux.Handle("GET /r/security", s.reseller(s.securityPage))
	mux.Handle("POST /r/security/passkeys/options", s.reseller(s.passkeyRegisterOptions))
	mux.Handle("POST /r/security/passkeys", s.reseller(s.passkeyRegister))
	mux.Handle("POST /r/security/passkeys/{id}/delete", s.reseller(s.passkeyDelete))
	mux.Handle("POST /r/security/password/disable", s.reseller(s.passwordDisable))
	mux.Handle("POST /r/security/password", s.reseller(s.passwordReset))
	mux.Handle("POST /r/security/tokens", s.reseller(s.tokensCreate))
	mux.Handle("POST /r/security/tokens/{id}/revoke", s.reseller(s.tokenRevoke))

	// Customer area: the same handlers, limited to the customer's own account.
	sites, dbs, passkeys := gate{feature: "domains", changes: true}, gate{feature: "databases", changes: true}, gate{feature: "passkeys"}
	mux.Handle("GET /my", s.customer(gate{}, s.myOverview))
	mux.Handle("GET /my/sites", s.customer(sites, s.sitesPage))
	mux.Handle("POST /my/sites", s.customer(sites, s.sitesCreate))
	mux.Handle("POST /my/sites/{id}/delete", s.customer(sites, s.sitesDelete))
	mux.Handle("POST /my/sites/{id}/cache", s.customer(sites, s.siteCache))
	mux.Handle("POST /my/sites/{id}/firewall", s.customer(sites, s.siteFirewall))
	mux.Handle("GET /my/sites/{id}/rules", s.customer(sites, s.rulesPage))
	mux.Handle("POST /my/sites/{id}/rules", s.customer(sites, s.rulesSave))
	mux.Handle("GET /my/web", s.customer(sites, s.webPage))
	mux.Handle("POST /my/web/server", s.customer(sites, s.webServer))
	mux.Handle("POST /my/web/varnish", s.customer(sites, s.webVarnish))
	mux.Handle("POST /my/web/redis", s.customer(sites, s.webRedis))
	mux.Handle("POST /my/web/purge", s.customer(sites, s.webPurge))
	mux.Handle("GET /my/databases", s.customer(dbs, s.databasesPage))
	mux.Handle("POST /my/databases", s.customer(dbs, s.databasesCreate))
	mux.Handle("POST /my/databases/{id}/delete", s.customer(dbs, s.databasesDelete))
	mux.Handle("POST /my/databases/users", s.customer(dbs, s.databaseUsersCreate))
	mux.Handle("POST /my/databases/users/{id}/password", s.customer(dbs, s.databaseUsersPassword))
	mux.Handle("POST /my/databases/users/{id}/delete", s.customer(dbs, s.databaseUsersDelete))
	dns := gate{feature: "dns", changes: true}
	mux.Handle("GET /my/dns", s.customer(dns, s.dnsPage))
	mux.Handle("POST /my/dns", s.customer(dns, s.dnsCreate))
	mux.Handle("GET /my/dns/{id}", s.customer(dns, s.dnsZonePage))
	mux.Handle("POST /my/dns/{id}/delete", s.customer(dns, s.dnsZoneDelete))
	mux.Handle("POST /my/dns/{id}/records", s.customer(dns, s.dnsRecordCreate))
	mux.Handle("POST /my/dns/{id}/records/{rid}/delete", s.customer(dns, s.dnsRecordDelete))
	bk := gate{feature: "backups", changes: true}
	mux.Handle("GET /my/backups", s.customer(bk, s.backupsPage))
	mux.Handle("POST /my/backups/destinations/{id}/delete", s.customer(bk, s.destinationDelete))
	mux.Handle("POST /my/backups/policy", s.customer(bk, s.backupPolicySave))
	mux.Handle("POST /my/backups/run", s.customer(bk, s.backupNow))
	mux.Handle("POST /my/backups/oauth/start", s.customer(bk, s.oauthStart))
	mux.Handle("GET /my/backups/runs/{id}/restore", s.customer(bk, s.restorePage))
	mux.Handle("POST /my/backups/runs/{id}/restore", s.customer(bk, s.restoreRequest))
	mail := gate{feature: "mail", changes: true}
	mux.Handle("GET /my/mail", s.customer(mail, s.mailPage))
	mux.Handle("POST /my/mail", s.customer(mail, s.mailCreate))
	mux.Handle("GET /my/mail/{id}", s.customer(mail, s.mailDomainPage))
	mux.Handle("POST /my/mail/{id}/delete", s.customer(mail, s.mailDomainDelete))
	mux.Handle("POST /my/mail/{id}/mailboxes", s.customer(mail, s.mailboxCreate))
	mux.Handle("POST /my/mail/{id}/mailboxes/{mid}/password", s.customer(mail, s.mailboxPassword))
	mux.Handle("POST /my/mail/{id}/mailboxes/{mid}/webmail", s.customer(mail, s.mailboxWebmail))
	mux.Handle("POST /my/mail/{id}/mailboxes/{mid}/delete", s.customer(mail, s.mailboxDelete))
	mux.Handle("POST /my/mail/{id}/aliases", s.customer(mail, s.aliasCreate))
	mux.Handle("POST /my/mail/{id}/aliases/{aid}/delete", s.customer(mail, s.aliasDelete))
	mux.Handle("GET /my/security", s.customer(gate{}, s.securityPage))
	mux.Handle("POST /my/security/passkeys/options", s.customer(passkeys, s.passkeyRegisterOptions))
	mux.Handle("POST /my/security/passkeys", s.customer(passkeys, s.passkeyRegister))
	mux.Handle("POST /my/security/passkeys/{id}/delete", s.customer(gate{}, s.passkeyDelete))
	mux.Handle("POST /my/security/password/disable", s.customer(passkeys, s.passwordDisable))
	mux.Handle("POST /my/security/password", s.customer(gate{}, s.passwordReset))
	mux.Handle("POST /my/security/tokens", s.customer(gate{feature: "api"}, s.tokensCreate))
	mux.Handle("POST /my/security/tokens/{id}/revoke", s.customer(gate{}, s.tokenRevoke))

	// JSON API: bearer tokens only (see api.go).
	mux.Handle("GET /api/v1/me", s.api(readOf(""), s.apiMe))
	mux.Handle("GET /api/v1/sites", s.api(readOf("domains"), s.apiSites))
	mux.Handle("POST /api/v1/sites", s.api(modifyOf("domains"), s.apiSiteCreate))
	mux.Handle("POST /api/v1/sites/{id}/cache", s.api(modifyOf("domains"), s.apiSiteCache))
	mux.Handle("POST /api/v1/sites/{id}/firewall", s.api(modifyOf("domains"), s.apiSiteFirewall))
	mux.Handle("DELETE /api/v1/sites/{id}", s.api(fullOf("domains"), s.apiSiteDelete))
	mux.Handle("GET /api/v1/databases", s.api(readOf("databases"), s.apiDatabases))
	mux.Handle("POST /api/v1/databases", s.api(modifyOf("databases"), s.apiDatabaseCreate))
	mux.Handle("DELETE /api/v1/databases/{id}", s.api(fullOf("databases"), s.apiDatabaseDelete))
	mux.Handle("GET /api/v1/database-users", s.api(readOf("databases"), s.apiDatabaseUsers))
	mux.Handle("POST /api/v1/database-users", s.api(modifyOf("databases"), s.apiDatabaseUserCreate))
	mux.Handle("POST /api/v1/database-users/{id}/password", s.api(fullOf("databases"), s.apiDatabaseUserPassword))
	mux.Handle("DELETE /api/v1/database-users/{id}", s.api(fullOf("databases"), s.apiDatabaseUserDelete))
	mux.Handle("GET /api/v1/accounts", s.api(readOf("accounts"), s.apiAccounts))
	mux.Handle("POST /api/v1/accounts", s.api(modifyOf("accounts"), s.apiAccountCreate))
	mux.Handle("GET /api/v1/accounts/{id}", s.api(readOf("accounts"), s.apiAccount))
	mux.Handle("POST /api/v1/accounts/{id}/suspend", s.api(modifyOf("accounts"), s.apiAccountSuspend))
	mux.Handle("POST /api/v1/accounts/{id}/unsuspend", s.api(modifyOf("accounts"), s.apiAccountUnsuspend))
	mux.Handle("POST /api/v1/accounts/{id}/plan", s.api(modifyOf("accounts"), s.apiAccountPlan))
	mux.Handle("POST /api/v1/accounts/{id}/password", s.api(fullOf("accounts"), s.apiAccountPassword))
	mux.Handle("DELETE /api/v1/accounts/{id}", s.api(fullOf("accounts"), s.apiAccountTerminate))
	mux.Handle("GET /api/v1/plans", s.api(readOf("plans"), s.apiPlans))
	// Billing provisioning API: HMAC-signed by a billing integration (see provisioning.go).
	mux.Handle("GET /api/v1/provisioning/ping", s.billing(s.provPing))
	mux.Handle("POST /api/v1/provisioning/accounts", s.billing(s.provCreate))
	mux.Handle("GET /api/v1/provisioning/accounts/{external_id}", s.billing(s.provGet))
	mux.Handle("POST /api/v1/provisioning/accounts/{external_id}/suspend", s.billing(s.provSuspend))
	mux.Handle("POST /api/v1/provisioning/accounts/{external_id}/unsuspend", s.billing(s.provUnsuspend))
	mux.Handle("PUT /api/v1/provisioning/accounts/{external_id}/plan", s.billing(s.provPlan))
	mux.Handle("PUT /api/v1/provisioning/accounts/{external_id}/password", s.billing(s.provPassword))
	mux.Handle("POST /api/v1/provisioning/accounts/{external_id}/login-link", s.billing(s.provLoginLink))
	mux.Handle("DELETE /api/v1/provisioning/accounts/{external_id}", s.billing(s.provTerminate))
	mux.Handle("/api/v1/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonError(w, http.StatusNotFound, "No such API endpoint.")
	}))

	return http.NewCrossOriginProtection().Handler(securityHeaders(mux))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
			"frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache") // TODO: content-hashed asset URLs + long max-age
		next.ServeHTTP(w, r)
	})
}

// â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€ sessions

func (s *Server) cookieName() string {
	if s.opt.CookieSecure {
		return "__Host-op_session" // requires Secure + Path=/ + no Domain
	}
	return "op_session"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: token, Path: "/",
		HttpOnly: true, Secure: s.opt.CookieSecure, SameSite: http.SameSiteStrictMode,
		MaxAge: int(s.opt.SessionAbsolute.Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.opt.CookieSecure, SameSite: http.SameSiteStrictMode,
	})
}

// csrfToken is derived from the secret session token: unforgeable without the cookie,
// and needs no server-side storage.
func csrfToken(sessionToken string) string {
	sum := sha256.Sum256([]byte("ultrapanel-csrf:" + sessionToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type viewer struct {
	Principal  paneldb.Principal
	session    string
	CSRF       string
	SignedInAt time.Time
	// ViaLink: the session came from a billing login link.
	ViaLink bool
	// Account is set for customers: their own account, plan and usage.
	Account *paneldb.CustomerAccount
	// Reseller is set for resellers: their package and usage.
	Reseller *paneldb.Reseller
	// Base is the URL prefix of the viewer's area: "" for admins, "/my" for customers,
	// "/r" for resellers.
	Base string
	// via is how the request came in, for the audit log: "ui" (session) or "api" (token).
	via string
	// token is the API token of an API request.
	token *paneldb.APIToken
	// billing is the billing integration of a provisioning request.
	billing *paneldb.BillingIntegration
}

// nav is the page key for a page of the viewer's area ("sites" or "my/sites").
// render turns it back into the page's URL.
func (v *viewer) nav(name string) string {
	return strings.TrimPrefix(v.Base+"/"+name, "/")
}

// scope is the set of accounts the viewer may see and change.
func (v *viewer) scope() paneldb.Scope {
	switch {
	case v.Account != nil:
		return paneldb.OnlyAccount(v.Account.ID)
	case v.Reseller != nil:
		return paneldb.OnlyReseller(v.Reseller.ID)
	case v.Principal.Kind == "admin":
		return paneldb.AllAccounts
	}
	return paneldb.Scope{} // matches nothing
}

// IsAdmin: the viewer is an administrator (the provider).
func (v *viewer) IsAdmin() bool { return v.Principal.Kind == "admin" }

type ctxKey struct{}

func viewerFrom(ctx context.Context) *viewer {
	v, _ := ctx.Value(ctxKey{}).(*viewer)
	return v
}

// homeOf is where a principal of this kind lands after signing in.
func homeOf(kind string) string {
	switch kind {
	case "user":
		return "/my"
	case "reseller":
		return "/r"
	}
	return "/"
}

// admin requires an active admin session and, for unsafe methods, a valid CSRF token.
func (s *Server) admin(h http.HandlerFunc) http.Handler { return s.area("admin", gate{}, h) }

// signedIn accepts anyone signed in (sign-out).
func (s *Server) signedIn(h http.HandlerFunc) http.Handler { return s.area("", gate{}, h) }

// customer requires an active customer session with an account. The gate adds a plan
// feature the route needs and whether it changes hosting resources (refused while the
// account is suspended, moving or terminating).
func (s *Server) customer(g gate, h http.HandlerFunc) http.Handler { return s.area("user", g, h) }

// reseller requires an active reseller session.
func (s *Server) reseller(h http.HandlerFunc) http.Handler { return s.area("reseller", gate{}, h) }

type gate struct {
	feature string // must be in the plan's feature set ("" = none)
	changes bool   // changes hosting resources
}

// area loads the session's principal and checks it may use this part of the panel.
// kind is "admin", "user", "reseller", or "" for any of them.
func (s *Server) area(kind string, g gate, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		c, err := r.Cookie(s.cookieName())
		if err != nil || c.Value == "" {
			s.toLogin(w, r)
			return
		}
		sess, err := s.db.TouchSession(ctx, c.Value, s.opt.SessionIdle)
		if err != nil {
			if !errors.Is(err, paneldb.ErrNotFound) {
				s.serverError(w, r, err)
				return
			}
			s.clearSessionCookie(w)
			s.toLogin(w, r)
			return
		}
		endSession := func() {
			s.db.DeleteSession(ctx, c.Value)
			s.clearSessionCookie(w)
			s.toLogin(w, r)
		}
		p, err := s.db.PrincipalByID(ctx, sess.PrincipalID)
		if err != nil || !canSignIn(p) {
			endSession()
			return
		}
		if kind != "" && p.Kind != kind {
			// Signed in, but this is the other area: send them home, keep the session.
			s.redirect(w, r, homeOf(p.Kind))
			return
		}
		v := &viewer{Principal: p, session: c.Value, CSRF: csrfToken(c.Value), SignedInAt: sess.CreatedAt, ViaLink: sess.ViaLink}
		if sess.ViaLink {
			v.SignedInAt = time.Time{} // a login link never counts as a recent sign-in
		}
		if p.Kind == "user" {
			acct, err := s.db.AccountOfPrincipal(ctx, p.ID)
			if errors.Is(err, paneldb.ErrNotFound) {
				endSession() // the account is gone
				return
			}
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			v.Account, v.Base = &acct, "/my"
		}
		if p.Kind == "reseller" {
			rs, err := s.db.ResellerByID(ctx, p.ID)
			if errors.Is(err, paneldb.ErrNotFound) {
				endSession()
				return
			}
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			v.Reseller, v.Base = &rs, "/r"
		}
		unsafe := r.Method != http.MethodGet && r.Method != http.MethodHead
		if unsafe {
			got := r.Header.Get("X-CSRF-Token")
			if got == "" {
				got = r.PostFormValue("csrf_token")
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(v.CSRF)) != 1 {
				http.Error(w, "invalid CSRF token", http.StatusForbidden)
				return
			}
		}
		r = r.WithContext(context.WithValue(ctx, ctxKey{}, v))
		if a := v.Account; a != nil {
			if g.feature != "" && !a.Has(g.feature) {
				s.blocked(w, r, "Your plan doesn't include this. Ask your hosting provider if you need it.")
				return
			}
			if g.changes && unsafe && !a.Writable() {
				s.blocked(w, r, "Your account is "+a.Status+", so changes are paused. Contact your hosting provider.")
				return
			}
		}
		h(w, r)
	})
}

// blocked tells a customer why a page or change isn't available to them.
func (s *Server) blocked(w http.ResponseWriter, r *http.Request, msg string) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		jsonError(w, http.StatusForbidden, msg)
		return
	}
	s.render(w, r, http.StatusForbidden, "blocked", page{Title: "Not available", Error: msg})
}

// redirect sends the browser elsewhere, also from an htmx request.
func (s *Server) redirect(w http.ResponseWriter, r *http.Request, to string) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", to)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) toLogin(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", "/login")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.opt.Logger.Error("request failed", "path", r.URL.Path, "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// clientIP uses the socket peer. Phase 2 slice 1 trusts no proxy headers.
func clientIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func (s *Server) audit(r *http.Request, action, targetKind, targetID string, details any) {
	actor, via := "", "ui"
	if v := viewerFrom(r.Context()); v != nil {
		actor = v.Principal.ID
		if v.via != "" {
			via = v.via
		}
		// Which token or billing integration made the change.
		switch {
		case v.token != nil:
			details = withDetail(details, "token", v.token.ID)
		case v.billing != nil:
			details = withDetail(details, "integration", v.billing.Name)
		}
	}
	if err := s.db.Audit(r.Context(), paneldb.AuditEntry{
		ActorID: actor, Via: via, IP: clientIP(r), Action: action,
		TargetKind: targetKind, TargetID: targetID, Details: details,
	}); err != nil {
		s.opt.Logger.Error("audit write failed", "action", action, "err", err)
	}
}

// withDetail adds key to an audit details map (or makes one).
func withDetail(details any, key, value string) any {
	switch m := details.(type) {
	case map[string]any:
		m[key] = value
	case map[string]string:
		m[key] = value
	case nil:
		return map[string]string{key: value}
	}
	return details
}
