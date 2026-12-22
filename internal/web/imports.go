package web

// Importing a cPanel backup into a new account (admins only, ADR-031).

import (
	"errors"
	"net/http"
	"strings"

	"github.com/ourpanel/ourpanel/internal/cpbackup"
	"github.com/ourpanel/ourpanel/internal/paneldb"
)

// importError answers what an import can run into. It reports whether it handled err.
func (s *Server) importError(w http.ResponseWriter, r *http.Request, err error, stateMsg, php string) bool {
	var item *paneldb.ImportItemError
	switch {
	case errors.Is(err, paneldb.ErrNotEmpty):
		s.renderAccount(w, r, http.StatusConflict, page{Error: "The account already has sites or databases. Import into a new account, so nothing is overwritten."})
		return true
	case errors.As(err, &item):
		code, msg, ok := siteError(item.Err, php)
		if item.Database != "" {
			code, msg, ok = dbError(r, item.Err, "database")
		}
		if ok {
			s.renderAccount(w, r, code, page{Error: item.Site + item.Database + ": " + msg + " Nothing was imported."})
			return true
		}
	}
	return s.lifecycleError(w, r, err, stateMsg)
}

func (s *Server) importStart(w http.ResponseWriter, r *http.Request) {
	id, file := r.PathValue("id"), strings.TrimSpace(r.PostFormValue("file"))
	if !cpbackup.ValidFile(file) {
		s.renderAccount(w, r, http.StatusUnprocessableEntity, page{Error: "Give the backup's file name, without a folder. It ends in .tar.gz, .tgz or .tar."})
		return
	}
	importID, err := s.db.StartImport(r.Context(), id, file, viewerFrom(r.Context()).Principal.ID)
	if s.importError(w, r, err, "This account can't take an import now: one is already open, or the account is moving, suspended or being terminated.", "") {
		return
	}
	s.audit(r, "account.import_started", "account", id, map[string]string{"import": importID, "file": file})
	s.renderAccount(w, r, http.StatusOK, page{Notice: "The server is reading the backup. Refresh in a moment to see what it holds."})
}

func (s *Server) importConfirm(w http.ResponseWriter, r *http.Request) {
	id, importID := r.PathValue("id"), r.PathValue("import")
	r.ParseForm()
	c := paneldb.ImportChoice{Sites: r.PostForm["site"], Databases: r.PostForm["database"], PHP: r.PostFormValue("php"), Password: dbPassword()}
	user, err := s.db.ConfirmImport(r.Context(), id, importID, c, s.seal)
	if s.importError(w, r, err, "That import isn't waiting for a review any more.", c.PHP) {
		return
	}
	s.audit(r, "account.import_confirmed", "account", id, map[string]any{"import": importID, "sites": len(c.Sites), "databases": len(c.Databases)})
	p := page{Notice: "Import started: the sites and databases are being made, then the files and data come in."}
	if user != "" {
		p.Secret = &secret{Label: "Password for " + user + "@localhost", Value: c.Password,
			Hint: "The sites' own settings (wp-config.php, for example) still name the old database, user and password: change them to the new ones below. It isn't shown again."}
	}
	s.renderAccount(w, r, http.StatusOK, p)
}

func (s *Server) importRetry(w http.ResponseWriter, r *http.Request) {
	id, importID := r.PathValue("id"), r.PathValue("import")
	if s.importError(w, r, s.db.RetryImport(r.Context(), id, importID), "That import can't be tried again.", "") {
		return
	}
	s.audit(r, "account.import_retried", "account", id, map[string]string{"import": importID})
	s.renderAccount(w, r, http.StatusOK, page{Notice: "Trying the import again."})
}

func (s *Server) importDiscard(w http.ResponseWriter, r *http.Request) {
	id, importID := r.PathValue("id"), r.PathValue("import")
	if s.importError(w, r, s.db.DiscardImport(r.Context(), id, importID), "That import isn't waiting for a review any more.", "") {
		return
	}
	s.audit(r, "account.import_discarded", "account", id, map[string]string{"import": importID})
	s.renderAccount(w, r, http.StatusOK, page{Notice: "Import discarded. The backup file is still on the server."})
}
