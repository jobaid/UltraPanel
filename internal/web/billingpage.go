package web

// The Billing page: billing integrations (FOSSBilling first). Creating one or rotating its
// key shows the key once; the panel keeps it sealed with its key file, because it needs the
// key itself to check each request's signature.

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/ourpanel/ourpanel/internal/paneldb"
)

const maxAllowedIPs = 50

type billingData struct {
	Integrations []paneldb.BillingIntegration
	Kinds        []string
	Form         map[string]string
	Recent       bool
	APIBase      string
}

func (s *Server) renderBilling(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string) {
	list, err := s.db.ListBillingIntegrations(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if form == nil {
		form = map[string]string{"kind": "fossbilling"}
	}
	p.Title, p.Active, p.URL = "Billing", "billing", "/billing"
	p.Data = billingData{Integrations: list, Kinds: paneldb.BillingKinds, Form: form,
		Recent: viewerFrom(r.Context()).RecentSignIn(), APIBase: s.apiBase() + "/provisioning"}
	s.render(w, r, status, "billing", p)
}

func (s *Server) billingPage(w http.ResponseWriter, r *http.Request) {
	s.renderBilling(w, r, http.StatusOK, page{}, nil)
}

// parseAllowedIPs reads addresses and networks separated by commas, spaces or new lines.
func parseAllowedIPs(in string) ([]netip.Prefix, string) {
	out := []netip.Prefix{}
	for _, f := range strings.FieldsFunc(in, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		var p netip.Prefix
		if strings.Contains(f, "/") {
			pp, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, "Not an address or network: " + f
			}
			p = pp.Masked()
		} else {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return nil, "Not an address or network: " + f
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if len(out) > maxAllowedIPs {
		return nil, "At most 50 addresses or networks."
	}
	return out, ""
}

func newBillingKey() string {
	secret, _ := paneldb.NewTokenSecret()
	return "opbk_" + secret
}

// billingSecret shows a key once, with what to enter in the billing system.
func (s *Server) billingSecret(id, key string) *secret {
	return &secret{
		Label:        "Billing key",
		Value:        key,
		CommandLabel: "In FOSSBilling, add a server with these settings:",
		Command:      serverSettings(s.uiBase(), id, key),
		Hint:         "Copy the key now: it can't be shown again. Rotate it if it leaks.",
	}
}

// serverSettings lists what to enter in FOSSBilling's server form: the host name and port
// are separate fields there.
func serverSettings(base, id, key string) string {
	u, err := url.Parse(base)
	if err != nil {
		return "Username (integration id): " + id + "\nAccess hash (key): " + key
	}
	out := "Hostname: " + u.Hostname()
	if p := u.Port(); p != "" {
		out += "\nPort: " + p
	}
	return out + "\nUse secure connection: " + yesNo(u.Scheme == "https") +
		"\nUsername (integration id): " + id + "\nAccess hash (key): " + key
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func (s *Server) billingCreate(w http.ResponseWriter, r *http.Request) {
	form := map[string]string{
		"name":        strings.TrimSpace(r.PostFormValue("name")),
		"kind":        r.PostFormValue("kind"),
		"allowed_ips": strings.TrimSpace(r.PostFormValue("allowed_ips")),
	}
	bad := func(code int, msg string) { s.renderBilling(w, r, code, page{Error: msg}, form) }
	if !viewerFrom(r.Context()).RecentSignIn() {
		bad(http.StatusForbidden, "To create a billing key, sign out and sign in again first (your sign-in is older than 15 minutes).")
		return
	}
	name := cleanReason(form["name"])
	if name == "" || len([]rune(name)) > 64 {
		bad(http.StatusUnprocessableEntity, "Give the integration a name (up to 64 characters), like FOSSBilling.")
		return
	}
	if !slices.Contains(paneldb.BillingKinds, form["kind"]) {
		bad(http.StatusUnprocessableEntity, "Choose the billing system.")
		return
	}
	allowed, msg := parseAllowedIPs(form["allowed_ips"])
	if msg != "" {
		bad(http.StatusUnprocessableEntity, msg)
		return
	}
	key := newBillingKey()
	id, err := s.db.CreateBillingIntegration(r.Context(), form["kind"], name, allowed, []byte(key), s.seal)
	if errors.Is(err, paneldb.ErrConflict) {
		bad(http.StatusConflict, "An integration with that name already exists.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "billing.created", "billing_integration", id, map[string]any{"name": name, "kind": form["kind"], "allowed_ips": len(allowed)})
	s.renderBilling(w, r, http.StatusOK, page{Notice: "Integration " + name + " created.", Secret: s.billingSecret(id, key)}, nil)
}

func (s *Server) billingRotate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !viewerFrom(r.Context()).RecentSignIn() {
		s.renderBilling(w, r, http.StatusForbidden, page{Error: "To rotate a billing key, sign out and sign in again first (your sign-in is older than 15 minutes)."}, nil)
		return
	}
	key := newBillingKey()
	err := s.db.RotateBillingKey(r.Context(), id, []byte(key), s.seal)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderBilling(w, r, http.StatusNotFound, page{Error: "That integration doesn't exist."}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "billing.key_rotated", "billing_integration", id, nil)
	s.renderBilling(w, r, http.StatusOK, page{Notice: "New key made. The old key stopped working; enter the new one in the billing system.",
		Secret: s.billingSecret(id, key)}, nil)
}

func (s *Server) billingUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	allowed, msg := parseAllowedIPs(r.PostFormValue("allowed_ips"))
	if msg != "" {
		s.renderBilling(w, r, http.StatusUnprocessableEntity, page{Error: msg}, nil)
		return
	}
	enabled := r.PostFormValue("enabled") == "on"
	err := s.db.UpdateBillingIntegration(r.Context(), id, enabled, allowed)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderBilling(w, r, http.StatusNotFound, page{Error: "That integration doesn't exist."}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "billing.updated", "billing_integration", id, map[string]any{"enabled": enabled, "allowed_ips": len(allowed)})
	s.renderBilling(w, r, http.StatusOK, page{Notice: "Integration saved."}, nil)
}
