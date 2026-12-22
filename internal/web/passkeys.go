package web

// Passkey (WebAuthn) sign-in and the "Sign-in & security" page.
//
// Ceremony rules:
//   - Every ceremony starts with a server challenge stored once in webauthn_challenges
//     (UNLOGGED, 5 minutes) and deleted when the reply comes back, so it can't be replayed.
//   - User verification (PIN, fingerprint, face) is required for registration and sign-in,
//     so a passkey sign-in counts as multi-factor.
//   - Sign-in is username-less (discoverable credentials): the authenticator returns the
//     user handle, a random value unrelated to the username.
//   - Changing sign-in methods needs a sign-in in the last 15 minutes, so a stolen session
//     cookie alone can't add an attacker's passkey or remove the owner's.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

const (
	challengeTTL    = 5 * time.Minute
	recentSignIn    = 15 * time.Minute
	maxCeremonyBody = 64 << 10
	passkeyBegins   = 60 // per IP per loginWindow: a login page asks once on load and every 4 minutes
	genericPasskey  = "That passkey couldn't be used to sign in here."
	needRecent      = "To change how you sign in, sign out and sign in again first (your sign-in is older than 15 minutes, or you came from a billing link)."
)

// newRelyingParty builds the WebAuthn settings from the address admins open. It returns
// nil and a reason when passkeys can't work at that address.
func newRelyingParty(uiURL string) (*webauthn.WebAuthn, string, error) {
	u, err := url.Parse(uiURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, "ULTRAPANEL_UI_URL is not a valid http(s) address.", nil
	}
	host := strings.ToLower(u.Hostname())
	if _, err := netip.ParseAddr(host); err == nil {
		return nil, "Passkeys need a host name, not an IP address. Set ULTRAPANEL_UI_URL to the panel's name " +
			"(for local testing, http://localhost:" + portOr(u, "8080") + ") and open the panel there.", nil
	}
	if u.Scheme == "http" && host != "localhost" && !strings.HasSuffix(host, ".localhost") {
		return nil, "Passkeys need HTTPS (plain http:// only works on localhost).", nil
	}
	origin := u.Scheme + "://" + strings.ToLower(u.Host)
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  host,
		RPDisplayName:         "UltraPanel",
		RPOrigins:             []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: challengeTTL, TimeoutUVD: challengeTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: challengeTTL, TimeoutUVD: challengeTTL},
		},
	})
	if err != nil {
		return nil, "", fmt.Errorf("web: passkey settings for %s: %w", origin, err)
	}
	return wa, "", nil
}

func portOr(u *url.URL, def string) string {
	if p := u.Port(); p != "" {
		return p
	}
	return def
}

// waUser adapts a principal and its passkeys to go-webauthn.
type waUser struct {
	handle []byte
	p      paneldb.Principal
	keys   []paneldb.Passkey
}

func (u *waUser) WebAuthnID() []byte          { return u.handle }
func (u *waUser) WebAuthnName() string        { return u.p.Username }
func (u *waUser) WebAuthnDisplayName() string { return u.p.Username }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(u.keys))
	for _, k := range u.keys {
		tr := make([]protocol.AuthenticatorTransport, len(k.Transports))
		for i, t := range k.Transports {
			tr[i] = protocol.AuthenticatorTransport(t)
		}
		out = append(out, webauthn.Credential{
			ID: k.CredentialID, PublicKey: k.PublicKey, AttestationFormat: k.AttestationFormat, Transport: tr,
			Flags: webauthn.CredentialFlags{
				UserPresent: true, UserVerified: true, BackupEligible: k.BackupEligible, BackupState: k.BackupState,
			},
			Authenticator: webauthn.Authenticator{AAGUID: k.AAGUID, SignCount: k.SignCount},
		})
	}
	return out
}

func (u *waUser) rowID(credentialID []byte) string {
	for _, k := range u.keys {
		if string(k.CredentialID) == string(credentialID) {
			return k.ID
		}
	}
	return ""
}

// ───────────────────────────── JSON plumbing

type ceremonyStart struct {
	ID        string `json:"id"`
	PublicKey any    `json:"publicKey"`
}

type ceremonyFinish struct {
	ID         string          `json:"id"`
	Nickname   string          `json:"nickname"`
	Credential json.RawMessage `json:"credential"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// readJSON accepts only application/json (which a cross-site form can't send without a
// CORS preflight) and at most maxCeremonyBody bytes.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/json" {
		jsonError(w, http.StatusUnsupportedMediaType, "Expected JSON.")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCeremonyBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		msg := "The browser sent a reply the panel couldn't read."
		if v := viewerFrom(r.Context()); v != nil && (v.via == "api" || v.via == "billing") {
			msg = apiDecodeError(err)
		}
		jsonError(w, http.StatusBadRequest, msg)
		return false
	}
	if dec.More() {
		jsonError(w, http.StatusBadRequest, "Send one JSON object.")
		return false
	}
	return true
}

// apiDecodeError tells an API client what was wrong with its JSON body.
func apiDecodeError(err error) string {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	var big *http.MaxBytesError
	switch {
	case errors.As(err, &big):
		return "The request body is too large."
	case errors.As(err, &syn), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return "The request body isn't valid JSON."
	case errors.As(err, &typ):
		return "Field " + typ.Field + " has the wrong type."
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return "Unknown field " + strings.TrimPrefix(err.Error(), "json: unknown field ") + "."
	}
	return "The request body isn't valid JSON."
}

func (s *Server) logCeremony(msg string, err error) {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		s.opt.Logger.Info(msg, "err", pe.Details, "info", pe.DevInfo)
		return
	}
	s.opt.Logger.Info(msg, "err", err)
}

// takeChallenge loads and deletes a stored ceremony. Unknown, malformed and expired ids
// all look the same to the caller.
func (s *Server) takeChallenge(r *http.Request, id, purpose string) (principalID string, sd webauthn.SessionData, err error) {
	if !reUUID.MatchString(id) {
		return "", sd, paneldb.ErrNotFound
	}
	principalID, raw, err := s.db.TakeChallenge(r.Context(), id, purpose)
	if err != nil {
		return "", sd, err
	}
	if err := json.Unmarshal(raw, &sd); err != nil {
		return "", sd, fmt.Errorf("web: stored challenge: %w", err)
	}
	return principalID, sd, nil
}

func (s *Server) putChallenge(r *http.Request, principalID, purpose string, sd *webauthn.SessionData) (string, error) {
	raw, err := json.Marshal(sd)
	if err != nil {
		return "", err
	}
	return s.db.PutChallenge(r.Context(), principalID, purpose, raw, challengeTTL)
}

// ───────────────────────────── sign-in

func (s *Server) passkeyLoginOptions(w http.ResponseWriter, r *http.Request) {
	if s.wa == nil {
		jsonError(w, http.StatusNotFound, s.passkeysOff)
		return
	}
	ok, err := s.db.RateLimitHit(r.Context(), "passkey:begin:"+clientIP(r).String(), passkeyBegins, loginWindow)
	if err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	if !ok {
		jsonError(w, http.StatusTooManyRequests, "Too many sign-in attempts. Wait 15 minutes and try again.")
		return
	}
	assertion, sd, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	id, err := s.putChallenge(r, "", "login", sd)
	if err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ceremonyStart{ID: id, PublicKey: assertion.Response})
}

func (s *Server) passkeyLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if s.wa == nil {
		jsonError(w, http.StatusNotFound, s.passkeysOff)
		return
	}
	var in ceremonyFinish
	if !readJSON(w, r, &in) {
		return
	}
	ok, err := s.db.RateLimitHit(ctx, "login:ip:"+clientIP(r).String(), loginLimit*3, loginWindow)
	if err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	if !ok {
		jsonError(w, http.StatusTooManyRequests, "Too many sign-in attempts. Wait 15 minutes and try again.")
		return
	}
	_, sd, err := s.takeChallenge(r, in.ID, "login")
	if errors.Is(err, paneldb.ErrNotFound) {
		jsonError(w, http.StatusBadRequest, "This sign-in request expired. Try again.")
		return
	}
	if err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(in.Credential)
	if err != nil {
		s.logCeremony("passkey sign-in: unreadable reply", err)
		jsonError(w, http.StatusBadRequest, genericPasskey)
		return
	}

	var owner *waUser
	lookup := func(_, userHandle []byte) (webauthn.User, error) {
		p, err := s.db.PrincipalByWebAuthnID(ctx, userHandle)
		if err != nil {
			return nil, err
		}
		keys, err := s.db.ListPasskeys(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		owner = &waUser{handle: userHandle, p: p, keys: keys}
		return owner, nil
	}
	failed := func(reason string, err error) {
		if owner != nil {
			s.db.Audit(ctx, paneldb.AuditEntry{ActorID: owner.p.ID, Via: "ui", IP: clientIP(r), Action: "login.failed",
				Details: map[string]string{"method": "passkey", "reason": reason}})
		}
		s.logCeremony("passkey sign-in rejected: "+reason, err)
	}
	_, cred, err := s.wa.ValidatePasskeyLogin(lookup, sd, parsed)
	if err != nil {
		failed("verification", err)
		jsonError(w, http.StatusUnauthorized, genericPasskey)
		return
	}
	if !canSignIn(owner.p) {
		failed("not allowed to sign in", nil)
		jsonError(w, http.StatusUnauthorized, genericPasskey)
		return
	}
	rowID := owner.rowID(cred.ID)
	if cred.Authenticator.CloneWarning {
		s.db.Audit(ctx, paneldb.AuditEntry{ActorID: owner.p.ID, Via: "ui", IP: clientIP(r),
			Action: "login.passkey_counter_regressed", TargetKind: "passkey", TargetID: rowID})
		failed("signature counter went backwards", nil)
		jsonError(w, http.StatusUnauthorized, "This passkey's use counter went backwards, which can mean it was copied. "+
			"Sign in another way and review your passkeys.")
		return
	}
	if err := s.db.RecordPasskeyUse(ctx, rowID, cred.Authenticator.SignCount, cred.Flags.BackupState); err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	token, err := s.db.CreateSession(ctx, owner.p.ID, paneldb.SessionOpts{
		Idle: s.opt.SessionIdle, Absolute: s.opt.SessionAbsolute, MFAPassed: true,
		IP: clientIP(r), UserAgent: truncate(r.UserAgent(), 300),
	})
	if err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	s.db.Audit(ctx, paneldb.AuditEntry{ActorID: owner.p.ID, Via: "ui", IP: clientIP(r), Action: "login.succeeded",
		TargetKind: "passkey", TargetID: rowID, Details: map[string]string{"method": "passkey"}})
	s.setSessionCookie(w, token)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": homeOf(owner.p.Kind)})
}

func (s *Server) jsonServerError(w http.ResponseWriter, r *http.Request, err error) {
	s.opt.Logger.Error("request failed", "path", r.URL.Path, "err", err)
	jsonError(w, http.StatusInternalServerError, "Something went wrong on the panel. Try again.")
}

// ───────────────────────────── registration

func (v *viewer) RecentSignIn() bool { return time.Since(v.SignedInAt) < recentSignIn }

func (s *Server) passkeyRegisterOptions(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if s.wa == nil {
		jsonError(w, http.StatusNotFound, s.passkeysOff)
		return
	}
	if !v.RecentSignIn() {
		jsonError(w, http.StatusForbidden, needRecent)
		return
	}
	user, err := s.waUserFor(r, v.Principal)
	if err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	if len(user.keys) >= paneldb.MaxPasskeys {
		jsonError(w, http.StatusConflict, fmt.Sprintf("You already have %d passkeys, the most allowed. Remove one first.", paneldb.MaxPasskeys))
		return
	}
	creation, sd, err := s.wa.BeginRegistration(user,
		webauthn.WithExclusions(webauthn.Credentials(user.WebAuthnCredentials()).CredentialDescriptors()))
	if err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	id, err := s.putChallenge(r, v.Principal.ID, "register", sd)
	if err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ceremonyStart{ID: id, PublicKey: creation.Response})
}

func (s *Server) waUserFor(r *http.Request, p paneldb.Principal) (*waUser, error) {
	handle, err := s.db.EnsureWebAuthnUserID(r.Context(), p.ID)
	if err != nil {
		return nil, err
	}
	keys, err := s.db.ListPasskeys(r.Context(), p.ID)
	if err != nil {
		return nil, err
	}
	return &waUser{handle: handle, p: p, keys: keys}, nil
}

// passkeyFromCredential is what gets stored from a verified registration.
func passkeyFromCredential(cred *webauthn.Credential, nickname string) paneldb.Passkey {
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		if len(t) <= 32 && len(transports) < 8 {
			transports = append(transports, string(t))
		}
	}
	return paneldb.Passkey{
		CredentialID: cred.ID, PublicKey: cred.PublicKey, SignCount: cred.Authenticator.SignCount,
		AAGUID: cred.Authenticator.AAGUID, Transports: transports, AttestationFormat: cred.AttestationFormat,
		BackupEligible: cred.Flags.BackupEligible, BackupState: cred.Flags.BackupState,
		Nickname: cleanNickname(nickname),
	}
}

// cleanNickname keeps a label printable and short; it is shown back to the admin only.
func cleanNickname(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1 // drop control and invisible formatting characters (bidi overrides)
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60])
	}
	if s == "" {
		s = "Passkey"
	}
	return s
}

func (s *Server) passkeyRegister(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	v := viewerFrom(ctx)
	if s.wa == nil {
		jsonError(w, http.StatusNotFound, s.passkeysOff)
		return
	}
	var in ceremonyFinish
	if !readJSON(w, r, &in) {
		return
	}
	if !v.RecentSignIn() {
		jsonError(w, http.StatusForbidden, needRecent)
		return
	}
	owner, sd, err := s.takeChallenge(r, in.ID, "register")
	if errors.Is(err, paneldb.ErrNotFound) || (err == nil && owner != v.Principal.ID) {
		jsonError(w, http.StatusBadRequest, "This request expired. Try again.")
		return
	}
	if err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(in.Credential)
	if err != nil {
		s.logCeremony("passkey registration: unreadable reply", err)
		jsonError(w, http.StatusBadRequest, "The browser sent a reply the panel couldn't read.")
		return
	}
	user, err := s.waUserFor(r, v.Principal)
	if err != nil {
		s.jsonServerError(w, r, err)
		return
	}
	cred, err := s.wa.CreateCredential(user, sd, parsed)
	if err != nil {
		s.logCeremony("passkey registration rejected", err)
		jsonError(w, http.StatusBadRequest, "The passkey couldn't be verified. Try again.")
		return
	}
	key := passkeyFromCredential(cred, in.Nickname)
	rowID, err := s.db.AddPasskey(ctx, v.Principal.ID, key)
	switch {
	case errors.Is(err, paneldb.ErrConflict):
		jsonError(w, http.StatusConflict, "This passkey is already registered.")
		return
	case errors.Is(err, paneldb.ErrTooManyPasskeys):
		jsonError(w, http.StatusConflict, fmt.Sprintf("You already have %d passkeys, the most allowed. Remove one first.", paneldb.MaxPasskeys))
		return
	case err != nil:
		s.jsonServerError(w, r, err)
		return
	}
	s.audit(r, "passkey.added", "passkey", rowID, map[string]any{"nickname": key.Nickname, "synced": key.BackupEligible})
	writeJSON(w, http.StatusOK, map[string]string{"redirect": v.Base + "/security?added=1"})
}

// ───────────────────────────── security page

type securityData struct {
	Passkeys    []paneldb.Passkey
	HasPassword bool
	Recent      bool
	PasskeysOff string
	Max         int
	CanAdd      bool // the plan includes passkeys (always true for admins)
	ViaLink     bool // the session came from a billing login link
	// API tokens
	Tokens      []paneldb.APIToken
	CanToken    bool     // admins, and customers whose plan includes "api"
	TokenScopes []string // scopes the viewer may give
	TokenModes  []string
	Lifetimes   []string
	MaxTokens   int
	APIBase     string
}

func (s *Server) renderSecurity(w http.ResponseWriter, r *http.Request, status int, p page) {
	v := viewerFrom(r.Context())
	// Reload the principal: the password may have changed in this request.
	pr, err := s.db.PrincipalByID(r.Context(), v.Principal.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	keys, err := s.db.ListPasskeys(r.Context(), v.Principal.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	tokens, err := s.db.ListTokens(r.Context(), v.Principal.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p.Title, p.Active = "Sign-in & security", v.nav("security")
	p.Data = securityData{Passkeys: keys, HasPassword: pr.PasswordHash != "", Recent: v.RecentSignIn(), ViaLink: v.ViaLink,
		PasskeysOff: s.passkeysOff, Max: paneldb.MaxPasskeys, CanAdd: v.Account == nil || v.Account.Has("passkeys"),
		Tokens: tokens, CanToken: v.Account == nil || v.Account.Has("api"), TokenScopes: tokenScopesFor(v),
		TokenModes: paneldb.TokenModes, Lifetimes: tokenLifetimes, MaxTokens: paneldb.MaxTokens, APIBase: s.apiBase()}
	s.render(w, r, status, "security", p)
}

func (s *Server) securityPage(w http.ResponseWriter, r *http.Request) {
	p := page{}
	if r.URL.Query().Get("added") == "1" {
		p.Notice = "Passkey added. You can now use it to sign in."
	}
	s.renderSecurity(w, r, http.StatusOK, p)
}

// signedOutOthers ends the viewer's other sessions after a sign-in method changed.
func (s *Server) signedOutOthers(r *http.Request) string {
	v := viewerFrom(r.Context())
	n, err := s.db.RevokeOtherSessions(r.Context(), v.Principal.ID, v.session)
	if err != nil {
		s.opt.Logger.Error("revoke sessions failed", "err", err)
		return ""
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" Signed out %d other session(s).", n)
}

func (s *Server) passkeyDelete(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if !v.RecentSignIn() {
		s.renderSecurity(w, r, http.StatusForbidden, page{Error: needRecent})
		return
	}
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		s.renderSecurity(w, r, http.StatusNotFound, page{Error: "That passkey doesn't exist."})
		return
	}
	nickname, err := s.db.DeletePasskey(r.Context(), v.Principal.ID, id)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		s.renderSecurity(w, r, http.StatusNotFound, page{Error: "That passkey doesn't exist."})
		return
	case errors.Is(err, paneldb.ErrLastSignInMethod):
		s.renderSecurity(w, r, http.StatusConflict, page{Error: "This is your only way to sign in. Turn password sign-in back on or add another passkey first."})
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "passkey.removed", "passkey", id, map[string]string{"nickname": nickname})
	s.renderSecurity(w, r, http.StatusOK, page{Notice: fmt.Sprintf("Passkey %q removed.", nickname) + s.signedOutOthers(r)})
}

func (s *Server) passwordDisable(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if !v.RecentSignIn() {
		s.renderSecurity(w, r, http.StatusForbidden, page{Error: needRecent})
		return
	}
	err := s.db.DisablePassword(r.Context(), v.Principal.ID)
	if errors.Is(err, paneldb.ErrLastSignInMethod) {
		s.renderSecurity(w, r, http.StatusConflict, page{Error: "Add a passkey before turning off password sign-in."})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "password.disabled", "principal", v.Principal.ID, nil)
	s.renderSecurity(w, r, http.StatusOK, page{Notice: "Password sign-in is off. Sign in with a passkey from now on." + s.signedOutOthers(r)})
}

func (s *Server) passwordReset(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	if !v.RecentSignIn() {
		s.renderSecurity(w, r, http.StatusForbidden, page{Error: needRecent})
		return
	}
	password := auth.GeneratePassword()
	hash, err := auth.HashPassword(password)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.db.SetPassword(r.Context(), v.Principal.ID, hash); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "password.changed", "principal", v.Principal.ID, nil)
	s.renderSecurity(w, r, http.StatusOK, page{
		Notice: "Password changed." + s.signedOutOthers(r),
		Secret: &secret{Label: "Your new password", Value: password,
			Hint: "Shown only once. Save it in your password manager now."},
	})
}
