package web

import (
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/jobaid/UltraPanel/internal/auth"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

var (
	reDBSuffix   = regexp.MustCompile(`^[a-z0-9_]{1,48}$`)
	reUserSuffix = regexp.MustCompile(`^[a-z0-9_]{1,22}$`)
)

type databasesData struct {
	Databases []paneldb.DatabaseRow
	Users     []paneldb.DatabaseUserRow
	Accounts  []paneldb.Account
	Form      map[string]string
}

// dbPassword returns a random password that also passes MySQL's validate_password
// MEDIUM policy (length, upper, lower, digit, special), should the server enforce it.
func dbPassword() string {
	for {
		p := auth.GeneratePassword()
		if strings.ContainsAny(p, "abcdefghjkmnpqrstuvwxyz") && strings.ContainsAny(p, "ABCDEFGHJKMNPQRSTUVWXYZ") &&
			strings.ContainsAny(p, "23456789") {
			return p[:10] + "-" + p[10:]
		}
	}
}

func (s *Server) seal(plaintext, aad []byte) ([]byte, error) {
	if s.opt.Secrets == nil {
		return nil, errors.New("no secret key configured (ULTRAPANEL_KEK_FILE)")
	}
	return s.opt.Secrets.Seal(plaintext, aad)
}

func (s *Server) databasesPage(w http.ResponseWriter, r *http.Request) {
	s.renderDatabases(w, r, http.StatusOK, page{}, nil)
}

func (s *Server) renderDatabases(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string) {
	v := viewerFrom(r.Context())
	dbs, err := s.db.ListDatabases(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	users, err := s.db.ListDatabaseUsers(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	accts, err := s.accountChoices(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if form == nil {
		form = map[string]string{}
	}
	p.Title, p.Active = "Databases", v.nav("databases")
	p.Data = databasesData{Databases: dbs, Users: users, Accounts: accts, Form: form}
	s.render(w, r, status, "databases", p)
}

// dbError maps the shared paneldb errors to a message, or reports false for a server error.
func dbError(r *http.Request, err error, what string) (int, string, bool) {
	switch {
	case errors.Is(err, paneldb.ErrConflict):
		return http.StatusConflict, "A " + what + " with that name already exists.", true
	case errors.Is(err, paneldb.ErrPlanLimit):
		return http.StatusUnprocessableEntity, "The plan doesn't allow more databases.", true
	case errors.Is(err, paneldb.ErrNoDBRole):
		if viewerFrom(r.Context()).Account != nil {
			return http.StatusUnprocessableEntity, "Databases aren't available on your server yet. Contact your hosting provider.", true
		}
		return http.StatusUnprocessableEntity, "This account's node doesn't run databases (it has no db role).", true
	case errors.Is(err, paneldb.ErrNotFound):
		return http.StatusUnprocessableEntity, "That account or database doesn't exist, or belongs to another account.", true
	case frozen(err):
		return http.StatusConflict, frozenText(err), true
	}
	return 0, "", false
}

// checkDatabase validates a new database (name without the t<uid>_ prefix).
func checkDatabase(account, name string) string {
	switch {
	case !reUUID.MatchString(account):
		return "Choose an account."
	case !reDBSuffix.MatchString(name):
		return "Database name: 1–48 lowercase letters, digits or underscores."
	}
	return ""
}

// checkDatabaseUser validates a new database user and the databases it gets.
func checkDatabaseUser(account, user string, databaseIDs []string) string {
	switch {
	case !reUUID.MatchString(account):
		return "Choose an account."
	case !reUserSuffix.MatchString(user):
		return "User name: 1–22 lowercase letters, digits or underscores."
	case len(databaseIDs) > 200:
		return "Too many databases."
	}
	for _, id := range databaseIDs {
		if !reUUID.MatchString(id) {
			return "Choose databases from the list."
		}
	}
	return ""
}

func (s *Server) databasesCreate(w http.ResponseWriter, r *http.Request) {
	form := map[string]string{
		"account": formAccount(r),
		"name":    strings.ToLower(strings.TrimSpace(r.PostFormValue("name"))),
	}
	bad := func(code int, msg string) { s.renderDatabases(w, r, code, page{Error: msg}, form) }
	if msg := checkDatabase(form["account"], form["name"]); msg != "" {
		bad(http.StatusUnprocessableEntity, msg)
		return
	}
	id, name, err := s.db.CreateDatabase(r.Context(), viewerFrom(r.Context()).scope(), paneldb.DatabaseInput{AccountID: form["account"], Suffix: form["name"]})
	if code, msg, ok := dbError(r, err, "database"); ok {
		bad(code, msg)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "database.created", "database", id, map[string]any{"name": name})
	s.renderDatabases(w, r, http.StatusOK, page{Notice: "Database " + name + " added. The server creates it within seconds."}, nil)
}

func (s *Server) databaseUsersCreate(w http.ResponseWriter, r *http.Request) {
	form := map[string]string{
		"account": formAccount(r),
		"user":    strings.ToLower(strings.TrimSpace(r.PostFormValue("user"))),
	}
	bad := func(code int, msg string) { s.renderDatabases(w, r, code, page{Error: msg}, form) }
	dbIDs := r.PostForm["databases"]
	if msg := checkDatabaseUser(form["account"], form["user"], dbIDs); msg != "" {
		bad(http.StatusUnprocessableEntity, msg)
		return
	}
	password := dbPassword()
	id, username, err := s.db.CreateDatabaseUser(r.Context(), viewerFrom(r.Context()).scope(), paneldb.DatabaseUserInput{
		AccountID: form["account"], Suffix: form["user"], Password: password, DatabaseIDs: dbIDs,
	}, s.seal)
	if code, msg, ok := dbError(r, err, "database user"); ok {
		bad(code, msg)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "database_user.created", "database_user", id, map[string]any{"username": username, "databases": len(dbIDs)})
	s.renderDatabases(w, r, http.StatusOK, page{
		Notice: "Database user " + username + " added.",
		Secret: &secret{
			Label: "Password for " + username + "@localhost",
			Value: password,
			Hint:  "It travels to the server encrypted and is erased from the panel once delivered. It isn't shown again.",
		},
	}, nil)
}

func (s *Server) databaseUsersPassword(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	password := dbPassword()
	username, err := s.db.ResetDatabaseUserPassword(r.Context(), viewerFrom(r.Context()).scope(), id, password, s.seal)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDatabases(w, r, http.StatusNotFound, page{Error: "That database user no longer exists."}, nil)
		return
	}
	if frozen(err) {
		s.renderDatabases(w, r, http.StatusConflict, page{Error: frozenText(err)}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "database_user.password_reset", "database_user", id, map[string]any{"username": username})
	s.renderDatabases(w, r, http.StatusOK, page{
		Notice: "New password queued for " + username + ". The old one works until the server applies it.",
		Secret: &secret{Label: "New password for " + username + "@localhost", Value: password, Hint: "It isn't shown again."},
	}, nil)
}

func (s *Server) databasesDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	name, err := s.db.DeleteDatabase(r.Context(), viewerFrom(r.Context()).scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDatabases(w, r, http.StatusNotFound, page{Error: "That database no longer exists."}, nil)
		return
	}
	if frozen(err) {
		s.renderDatabases(w, r, http.StatusConflict, page{Error: frozenText(err)}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "database.deleted", "database", id, map[string]any{"name": name})
	s.renderDatabases(w, r, http.StatusOK, page{Notice: "Database " + name + " deleted, with its data."}, nil)
}

func (s *Server) databaseUsersDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !reUUID.MatchString(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	name, err := s.db.DeleteDatabaseUser(r.Context(), viewerFrom(r.Context()).scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDatabases(w, r, http.StatusNotFound, page{Error: "That database user no longer exists."}, nil)
		return
	}
	if frozen(err) {
		s.renderDatabases(w, r, http.StatusConflict, page{Error: frozenText(err)}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "database_user.deleted", "database_user", id, map[string]any{"username": name})
	s.renderDatabases(w, r, http.StatusOK, page{Notice: "Database user " + name + " removed."}, nil)
}
