package web

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/mailcfg"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

type mailData struct {
	Domains []paneldb.MailDomain
	Free    []paneldb.Site // sites without mail
}

type mailDomainData struct {
	Domain    paneldb.MailDomain
	Mailboxes []paneldb.Mailbox
	Aliases   []paneldb.MailAlias
	Form      map[string]string
}

func (s *Server) mailPage(w http.ResponseWriter, r *http.Request) {
	s.renderMail(w, r, http.StatusOK, page{})
}

func (s *Server) renderMail(w http.ResponseWriter, r *http.Request, status int, p page) {
	v := viewerFrom(r.Context())
	domains, err := s.db.ListMailDomains(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	sites, err := s.db.ListSites(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	has := map[string]bool{}
	for _, d := range domains {
		has[d.DomainID] = true
	}
	var free []paneldb.Site
	for _, site := range sites {
		if !has[site.ID] {
			free = append(free, site)
		}
	}
	p.Title, p.Active = "Mail", v.nav("mail")
	if p.URL == "" {
		p.URL = v.Base + "/mail"
	}
	p.Data = mailData{Domains: domains, Free: free}
	s.render(w, r, status, "mail", p)
}

func (s *Server) renderMailDomain(w http.ResponseWriter, r *http.Request, status int, id string, p page, form map[string]string) {
	v := viewerFrom(r.Context())
	d, boxes, aliases, err := s.db.MailDomainByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderMail(w, r, http.StatusNotFound, page{Error: "That mail domain no longer exists."})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if form == nil {
		form = map[string]string{}
	}
	p.Title, p.Active, p.URL = "Mail · "+d.Name, v.nav("mail"), v.Base+"/mail/"+d.ID
	p.Data = mailDomainData{Domain: d, Mailboxes: boxes, Aliases: aliases, Form: form}
	s.render(w, r, status, "maildomain", p)
}

// mailError maps a mail store error to a status and message (ok false: not handled).
func mailError(r *http.Request, err error, conflict string) (int, string, bool) {
	var me mailcfg.Error
	switch {
	case errors.As(err, &me):
		return http.StatusUnprocessableEntity, string(me), true
	case errors.Is(err, paneldb.ErrConflict):
		return http.StatusConflict, conflict, true
	case errors.Is(err, paneldb.ErrPlanLimit):
		return http.StatusUnprocessableEntity, "The plan allows no more mailboxes.", true
	case errors.Is(err, paneldb.ErrNoMailNode) && viewerFrom(r.Context()).IsAdmin():
		return http.StatusUnprocessableEntity, "No mail server is ready. Add a node with the mail role on Nodes.", true
	case errors.Is(err, paneldb.ErrNoMailNode):
		return http.StatusUnprocessableEntity, "Mail hosting isn't available yet. Contact your hosting provider.", true
	case frozen(err):
		return http.StatusConflict, frozenText(err), true
	case errors.Is(err, paneldb.ErrMailSuspended):
		return http.StatusConflict, "The account is suspended, so its mailboxes can't sign in.", true
	}
	return 0, "", false
}

func (s *Server) mailCreate(w http.ResponseWriter, r *http.Request) {
	id, name, err := s.db.CreateMailDomain(r.Context(), viewerFrom(r.Context()).scope(), r.PostFormValue("domain"), s.seal)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderMail(w, r, http.StatusUnprocessableEntity, page{Error: "Choose one of the sites."})
		return
	}
	if code, msg, ok := mailError(r, err, "That domain already has mail."); ok {
		s.renderMail(w, r, code, page{Error: msg})
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "mail_domain.created", "mail_domain", id, map[string]any{"domain": name})
	s.renderMailDomain(w, r, http.StatusOK, id, page{Notice: "Mail turned on for " + name + ". Add mailboxes below."}, nil)
}

func (s *Server) mailDomainPage(w http.ResponseWriter, r *http.Request) {
	s.renderMailDomain(w, r, http.StatusOK, r.PathValue("id"), page{}, nil)
}

func (s *Server) mailDomainDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name, err := s.db.DeleteMailDomain(r.Context(), viewerFrom(r.Context()).scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderMail(w, r, http.StatusNotFound, page{Error: "That mail domain no longer exists."})
		return
	}
	if code, msg, ok := mailError(r, err, ""); ok {
		s.renderMailDomain(w, r, code, id, page{Error: msg}, nil)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "mail_domain.deleted", "mail_domain", id, map[string]any{"domain": name})
	s.renderMail(w, r, http.StatusOK, page{Notice: "Mail turned off for " + name + ". Its mailboxes and aliases are gone."})
}

// mailItemResult renders the outcome of a mailbox or alias change on the domain page.
func (s *Server) mailItemResult(w http.ResponseWriter, r *http.Request, id string, err error, conflict string, form map[string]string) bool {
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderMailDomain(w, r, http.StatusNotFound, id, page{Error: "That no longer exists."}, form)
		return false
	}
	if code, msg, ok := mailError(r, err, conflict); ok {
		s.renderMailDomain(w, r, code, id, page{Error: msg}, form)
		return false
	}
	if err != nil {
		s.serverError(w, r, err)
		return false
	}
	return true
}

func mailSecret(address, password string) *secret {
	return &secret{Label: "Password for " + address, Value: password,
		Hint: "Only a hash is kept. It isn't shown again; set a new one if it's lost."}
}

func (s *Server) mailboxCreate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	form := map[string]string{"local": strings.ToLower(strings.TrimSpace(r.PostFormValue("local"))), "quota": strings.TrimSpace(r.PostFormValue("quota"))}
	quota := 0
	if form["quota"] != "" {
		n, err := strconv.Atoi(form["quota"])
		if err != nil || n < 0 {
			s.renderMailDomain(w, r, http.StatusUnprocessableEntity, id, page{Error: "Mailbox size must be a number of MB."}, form)
			return
		}
		quota = n
	}
	password := auth.GeneratePassword()
	hash, err := auth.HashMailPassword(password)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mid, address, err := s.db.CreateMailbox(r.Context(), viewerFrom(r.Context()).scope(), id, form["local"], hash, quota)
	if !s.mailItemResult(w, r, id, err, "That mailbox already exists.", form) {
		return
	}
	s.audit(r, "mailbox.created", "mail_domain", id, map[string]any{"mailbox": mid, "address": address})
	s.renderMailDomain(w, r, http.StatusOK, id, page{Notice: "Mailbox " + address + " added.", Secret: mailSecret(address, password)}, nil)
}

func (s *Server) mailboxPassword(w http.ResponseWriter, r *http.Request) {
	id, mid := r.PathValue("id"), r.PathValue("mid")
	password := auth.GeneratePassword()
	hash, err := auth.HashMailPassword(password)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	address, err := s.db.SetMailboxPassword(r.Context(), viewerFrom(r.Context()).scope(), id, mid, hash)
	if !s.mailItemResult(w, r, id, err, "", nil) {
		return
	}
	s.audit(r, "mailbox.password_reset", "mail_domain", id, map[string]any{"mailbox": mid, "address": address})
	s.renderMailDomain(w, r, http.StatusOK, id, page{Notice: "New password for " + address + ". The old one works until the mail server has it.",
		Secret: mailSecret(address, password)}, nil)
}

var reWebmailToken = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// mailboxWebmail signs the viewer in to the mailbox's webmail: the mail node makes a
// one-time token, and the browser takes it to the node's Roundcube.
func (s *Server) mailboxWebmail(w http.ResponseWriter, r *http.Request) {
	id, mid := r.PathValue("id"), r.PathValue("mid")
	address, nodeID, host, err := s.db.WebmailTarget(r.Context(), viewerFrom(r.Context()).scope(), id, mid)
	if !s.mailItemResult(w, r, id, err, "", nil) {
		return
	}
	var token string
	if s.opt.Webmail == nil {
		err = errors.New("this panel can't reach mail servers")
	} else if token, err = s.opt.Webmail(r.Context(), nodeID, address); err == nil && !reWebmailToken.MatchString(token) {
		err = errors.New("the mail server sent a malformed token")
	}
	if err != nil {
		s.renderMailDomain(w, r, http.StatusBadGateway, id, page{Error: "Webmail couldn't be opened: " + err.Error()}, nil)
		return
	}
	s.audit(r, "mailbox.webmail", "mail_domain", id, map[string]any{"mailbox": mid, "address": address})
	http.Redirect(w, r, "https://"+host+"/?_task=login&ultrapanel_sso="+token, http.StatusSeeOther)
}

func (s *Server) mailboxDelete(w http.ResponseWriter, r *http.Request) {
	id, mid := r.PathValue("id"), r.PathValue("mid")
	address, err := s.db.DeleteMailbox(r.Context(), viewerFrom(r.Context()).scope(), id, mid)
	if !s.mailItemResult(w, r, id, err, "", nil) {
		return
	}
	s.audit(r, "mailbox.deleted", "mail_domain", id, map[string]any{"mailbox": mid, "address": address})
	s.renderMailDomain(w, r, http.StatusOK, id, page{Notice: "Mailbox " + address + " removed. It no longer receives mail."}, nil)
}

func (s *Server) aliasCreate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	form := map[string]string{"source": strings.ToLower(strings.TrimSpace(r.PostFormValue("source"))), "destinations": r.PostFormValue("destinations")}
	dests, err := mailcfg.Destinations(form["destinations"])
	var aid, source string
	if err == nil {
		aid, source, err = s.db.CreateMailAlias(r.Context(), viewerFrom(r.Context()).scope(), id, form["source"], dests)
	}
	if !s.mailItemResult(w, r, id, err, "That alias already exists.", form) {
		return
	}
	s.audit(r, "mail_alias.created", "mail_domain", id, map[string]any{"alias": aid, "source": source, "destinations": dests})
	s.renderMailDomain(w, r, http.StatusOK, id, page{Notice: source + " now forwards to " + strings.Join(dests, ", ") + "."}, nil)
}

func (s *Server) aliasDelete(w http.ResponseWriter, r *http.Request) {
	id, aid := r.PathValue("id"), r.PathValue("aid")
	source, err := s.db.DeleteMailAlias(r.Context(), viewerFrom(r.Context()).scope(), id, aid)
	if !s.mailItemResult(w, r, id, err, "", nil) {
		return
	}
	s.audit(r, "mail_alias.deleted", "mail_domain", id, map[string]any{"alias": aid, "source": source})
	s.renderMailDomain(w, r, http.StatusOK, id, page{Notice: "Alias " + source + " removed."}, nil)
}
