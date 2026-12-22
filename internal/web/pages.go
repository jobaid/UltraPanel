package web

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ourpanel/ourpanel/internal/auth"
	"github.com/ourpanel/ourpanel/internal/paneldb"
)

var (
	reHostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	reUsername = regexp.MustCompile(`^[a-z][a-z0-9]{2,30}$`)
	reEmail    = regexp.MustCompile(`^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,63}$`)
	reUUID     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	nodeRoles  = []string{"web", "db", "mail", "dns"}
)

const joinTokenTTL = 15 * time.Minute

// ───────────────────────────── dashboard

type dashboardData struct {
	Stats  paneldb.Stats
	Recent []paneldb.AuditRow
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	st, err := s.db.Stats(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	recent, err := s.db.RecentAudit(r.Context(), 8)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "dashboard", page{Title: "Dashboard", Active: "dashboard",
		Data: dashboardData{Stats: st, Recent: recent}})
}

// ───────────────────────────── nodes

type nodesData struct {
	Nodes []paneldb.Node
	Roles []string
	Form  map[string]string
}

func (s *Server) nodesPage(w http.ResponseWriter, r *http.Request) {
	s.renderNodes(w, r, http.StatusOK, page{}, nil)
}

func (s *Server) renderNodes(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string) {
	nodes, err := s.db.ListNodes(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p.Title, p.Active = "Nodes", "nodes"
	p.Data = nodesData{Nodes: nodes, Roles: nodeRoles, Form: form}
	s.render(w, r, status, "nodes", p)
}

func (s *Server) nodesCreate(w http.ResponseWriter, r *http.Request) {
	hostname := strings.ToLower(strings.TrimSpace(r.PostFormValue("hostname")))
	endpoint := strings.TrimSpace(r.PostFormValue("endpoint"))
	roles := r.PostForm["roles"]
	v4, v6, addrOK := nodeAddresses(r)
	form := map[string]string{"hostname": hostname, "endpoint": endpoint, "ipv4": v4, "ipv6": v6}

	if !reHostname.MatchString(hostname) || len(hostname) > 253 {
		s.renderNodes(w, r, http.StatusUnprocessableEntity, page{Error: "Enter a full hostname, like web1.example.com."}, form)
		return
	}
	if endpoint == "" {
		endpoint = hostname + ":7443"
	}
	if host, port, err := net.SplitHostPort(endpoint); err != nil || host == "" || !validPort(port) {
		s.renderNodes(w, r, http.StatusUnprocessableEntity, page{Error: "Agent address must be host:port, like web1.example.com:7443."}, form)
		return
	}
	if len(roles) == 0 {
		s.renderNodes(w, r, http.StatusUnprocessableEntity, page{Error: "Pick at least one role."}, form)
		return
	}
	if !addrOK {
		s.renderNodes(w, r, http.StatusUnprocessableEntity, page{Error: badAddresses}, form)
		return
	}
	for _, role := range roles {
		if !slices.Contains(nodeRoles, role) {
			http.Error(w, "unknown role", http.StatusBadRequest)
			return
		}
	}

	v := viewerFrom(r.Context())
	id, joinSecret, err := s.db.AddNode(r.Context(), hostname, endpoint, roles, v.Principal.ID, joinTokenTTL)
	if errors.Is(err, paneldb.ErrConflict) {
		s.renderNodes(w, r, http.StatusConflict, page{Error: "A node with that hostname already exists."}, form)
		return
	}
	if err == nil && (v4 != "" || v6 != "") {
		err = s.db.SetNodeAddresses(r.Context(), id, v4, v6)
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "node.added", "node", id, map[string]any{"hostname": hostname, "roles": roles, "ipv4": v4, "ipv6": v6})
	token := s.opt.JoinToken(joinSecret)
	cmd := "panel-agent enroll -master " + s.opt.PublicURL + " -token " + token
	if strings.HasPrefix(s.opt.PublicURL, "http://") {
		cmd += " -insecure-http"
	}
	s.renderNodes(w, r, http.StatusOK, page{
		Notice: "Node " + hostname + " added. It shows as enrolling until its agent joins.",
		Secret: &secret{
			Label:   "One-time join token (expires in 15 minutes)",
			Value:   token,
			Command: cmd,
			Hint:    "Copy it now. It isn't shown again. After enrolling, start the agent with: panel-agent serve",
		},
	}, nil)
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

// ───────────────────────────── accounts

type accountsData struct {
	Accounts []paneldb.Account
	Plans    []paneldb.Plan
	Nodes    []paneldb.Node // admins pick the node; a reseller's accounts go to the least used one
	Form     map[string]string
}

func (s *Server) accountsPage(w http.ResponseWriter, r *http.Request) {
	s.renderAccounts(w, r, http.StatusOK, page{}, nil)
}

func (s *Server) renderAccounts(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string) {
	v := viewerFrom(r.Context())
	accts, err := s.db.ListAccounts(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	plans, err := s.planChoices(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var webNodes []paneldb.Node
	if v.IsAdmin() {
		nodes, err := s.db.ListNodes(r.Context())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, n := range nodes {
			if slices.Contains(n.Roles, "web") {
				webNodes = append(webNodes, n)
			}
		}
	}
	p.Title, p.Active = "Accounts", v.nav("accounts")
	p.Data = accountsData{Accounts: accts, Plans: plans, Nodes: webNodes, Form: form}
	s.render(w, r, status, "accounts", p)
}

// checkAccount validates a new hosting account. node is "" when the panel picks it.
func checkAccount(username, email, plan, node string) string {
	switch {
	case !reUsername.MatchString(username):
		return "Username: 3–31 characters, lowercase letters and digits, starting with a letter."
	case !reEmail.MatchString(email):
		return "Enter a valid email address."
	case !reUUID.MatchString(plan):
		return "Choose a plan."
	case node != "" && !reUUID.MatchString(node):
		return "Choose a node."
	}
	return ""
}

// newAccountInput is who owns a new account and where it goes: an admin names the node
// (required); a reseller's account is theirs and goes to the least used ready node.
func newAccountInput(v *viewer, node string) (paneldb.AccountInput, string) {
	if v.Reseller != nil {
		return paneldb.AccountInput{ResellerID: v.Reseller.ID}, ""
	}
	if node == "" {
		return paneldb.AccountInput{}, "Choose a node."
	}
	return paneldb.AccountInput{NodeID: node}, ""
}

func (s *Server) accountsCreate(w http.ResponseWriter, r *http.Request) {
	form := map[string]string{
		"username": strings.ToLower(strings.TrimSpace(r.PostFormValue("username"))),
		"email":    strings.TrimSpace(r.PostFormValue("email")),
		"plan":     r.PostFormValue("plan"),
		"node":     r.PostFormValue("node"),
	}
	bad := func(status int, msg string) {
		s.renderAccounts(w, r, status, page{Error: msg}, form)
	}
	in, msg := newAccountInput(viewerFrom(r.Context()), form["node"])
	if msg == "" {
		msg = checkAccount(form["username"], form["email"], form["plan"], in.NodeID)
	}
	if msg != "" {
		bad(http.StatusUnprocessableEntity, msg)
		return
	}
	password := auth.GeneratePassword()
	hash, err := auth.HashPassword(password)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	in.Username, in.Email, in.PasswordHash, in.PlanID = form["username"], form["email"], hash, form["plan"]
	id, uid, err := s.db.CreateAccount(r.Context(), in)
	if code, msg, ok := resellerLimit(err); ok {
		bad(code, msg)
		return
	}
	if errors.Is(err, paneldb.ErrConflict) {
		bad(http.StatusConflict, "That username is already taken.")
		return
	}
	if errors.Is(err, paneldb.ErrNoRef) {
		bad(http.StatusUnprocessableEntity, "That plan or node doesn't exist.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "account.created", "account", id, map[string]any{"username": form["username"], "unix_uid": uid})
	s.renderAccounts(w, r, http.StatusOK, page{
		Notice: fmt.Sprintf("Account %s created (Linux user t%d). Setup is queued for its node.", form["username"], uid),
		Secret: &secret{
			Label: "Initial password for " + form["username"],
			Value: password,
			Hint:  "Give it to the customer securely. It isn't shown again.",
		},
	}, nil)
}

const badAddresses = "Public IPv4 must be an IPv4 address and public IPv6 an IPv6 address (or leave them empty)."

// nodeAddresses reads the ipv4 and ipv6 fields; ok is false unless each is empty or an
// address of its family.
func nodeAddresses(r *http.Request) (v4, v6 string, ok bool) {
	ok = true
	read := func(field string, want4 bool) string {
		s := strings.TrimSpace(r.PostFormValue(field))
		if s == "" {
			return ""
		}
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" || a.Is4() != want4 || a.Is4In6() {
			ok = false
			return s
		}
		return a.String()
	}
	return read("ipv4", true), read("ipv6", false), ok
}

// nodesAddresses sets the public addresses of an existing node. New DNS zones point
// their A and AAAA records there; existing zones keep theirs.
func (s *Server) nodesAddresses(w http.ResponseWriter, r *http.Request) {
	v4, v6, ok := nodeAddresses(r)
	if !ok {
		s.renderNodes(w, r, http.StatusUnprocessableEntity, page{Error: badAddresses}, nil)
		return
	}
	id := r.PostFormValue("node")
	err := s.db.SetNodeAddresses(r.Context(), id, v4, v6)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderNodes(w, r, http.StatusUnprocessableEntity, page{Error: "Choose a node."}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "node.addresses_set", "node", id, map[string]any{"ipv4": v4, "ipv6": v6})
	s.renderNodes(w, r, http.StatusOK, page{Notice: "Addresses saved. New DNS zones point there; existing zones keep their records."}, nil)
}
