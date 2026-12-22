package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ourpanel/ourpanel/internal/oauthdest"
	"github.com/ourpanel/ourpanel/internal/paneldb"
)

// Backups page: destinations, a policy and recent runs. For the admin (ADR-023) the
// node-wide ones; for a customer (ADR-026) their own Google Drive or OneDrive destinations
// within the plan's limits, their own schedule, and their account's runs to restore.

// backupOwner is whose destinations and policy the viewer manages: their account's, or ""
// (the admin's, node-wide).
func backupOwner(r *http.Request) string {
	if a := viewerFrom(r.Context()).Account; a != nil {
		return a.ID
	}
	return ""
}

type backupsData struct {
	OAuth        []oauthdest.Provider // offered: those the operator set up
	Destinations []paneldb.BackupDestination
	Policy       paneldb.BackupPolicy
	HasPolicy    bool
	Runs         []paneldb.BackupRun
	Form         map[string]string
}

func (s *Server) backupsPage(w http.ResponseWriter, r *http.Request) {
	s.renderBackups(w, r, http.StatusOK, page{}, nil)
}

func (s *Server) renderBackups(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string) {
	v, owner := viewerFrom(r.Context()), backupOwner(r)
	dests, err := s.db.ListBackupDestinations(r.Context(), owner)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	pol, err := s.db.BackupPolicyOf(r.Context(), owner)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	runs, err := s.db.ListBackupRuns(r.Context(), v.scope(), 50)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var offered []oauthdest.Provider
	for _, id := range []string{"gdrive", "onedrive"} {
		if p, ok := s.opt.OAuth[id]; ok && (v.Account == nil || len(dests) < v.Account.MaxBackupDestinations) {
			offered = append(offered, p)
		}
	}
	d := backupsData{OAuth: offered, Destinations: dests, Runs: runs, Form: form, Policy: paneldb.BackupPolicy{Time: "03:00", RetentionDays: 14, Enabled: true}}
	if v.Account != nil {
		d.Policy.RetentionDays = min(14, v.Account.BackupRetentionDays)
	}
	if pol != nil {
		d.Policy, d.HasPolicy = *pol, true
	}
	if d.Form == nil {
		d.Form = map[string]string{"provider": "s3"}
	}
	p.Title, p.Active, p.URL, p.Data = "Backups", v.nav("backups"), v.Base+"/backups", d
	s.render(w, r, status, "backups", p)
}

// backupError renders a refused setting (422) or a server error; ok false when it did.
func (s *Server) backupError(w http.ResponseWriter, r *http.Request, err error, form map[string]string) bool {
	var be paneldb.BackupError
	switch {
	case err == nil:
		return true
	case errors.As(err, &be):
		s.renderBackups(w, r, http.StatusUnprocessableEntity, page{Error: string(be)}, form)
	case errors.Is(err, paneldb.ErrNotFound):
		s.renderBackups(w, r, http.StatusNotFound, page{Error: "That destination no longer exists."}, form)
	case errors.Is(err, paneldb.ErrInUse):
		s.renderBackups(w, r, http.StatusConflict, page{Error: "The backup policy uses that destination. Choose another one there first."}, form)
	default:
		s.serverError(w, r, err)
	}
	return false
}

func (s *Server) destinationCreate(w http.ResponseWriter, r *http.Request) {
	if p := r.PostFormValue("provider"); p != "s3" && p != "sftp" { // OAuth ones come from oauthFinish
		s.renderBackups(w, r, http.StatusUnprocessableEntity, page{Error: "Choose S3-compatible or SFTP."}, nil)
		return
	}
	in := paneldb.BackupDestinationInput{Provider: r.PostFormValue("provider"), Name: r.PostFormValue("name"),
		Config: map[string]string{}, Secret: map[string]string{}}
	form := map[string]string{"provider": in.Provider, "name": in.Name}
	for _, k := range []string{"endpoint", "region", "bucket", "path", "host", "port", "user"} {
		if v := strings.TrimSpace(r.PostFormValue(in.Provider + "_" + k)); v != "" {
			in.Config[k], form[in.Provider+"_"+k] = v, v
		}
	}
	for _, k := range []string{"access_key_id", "secret_access_key", "key_pem"} {
		if v := strings.TrimSpace(r.PostFormValue(in.Provider + "_" + k)); v != "" {
			in.Secret[k] = v // never echoed back
		}
	}
	id, err := s.db.CreateBackupDestination(r.Context(), in, s.seal)
	if !s.backupError(w, r, err, form) {
		return
	}
	s.audit(r, "backup_destination.created", "backup_destination", id, map[string]any{"name": in.Name, "provider": in.Provider, "config": in.Config})
	s.renderBackups(w, r, http.StatusOK, page{Notice: "Destination " + strings.TrimSpace(in.Name) + " added."}, nil)
}

func (s *Server) destinationDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name, err := s.db.DeleteBackupDestination(r.Context(), backupOwner(r), id)
	if !s.backupError(w, r, err, nil) {
		return
	}
	s.audit(r, "backup_destination.deleted", "backup_destination", id, map[string]any{"name": name})
	s.renderBackups(w, r, http.StatusOK, page{Notice: "Destination " + name + " removed. Backups already there are left alone."}, nil)
}

func (s *Server) backupPolicySave(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.PostFormValue("retention_days"))
	in := paneldb.BackupPolicy{Time: r.PostFormValue("time"), RetentionDays: days, DestinationID: r.PostFormValue("destination"),
		Enabled: r.PostFormValue("enabled") == "on"}
	owner := backupOwner(r)
	if !s.backupError(w, r, s.db.SaveBackupPolicy(r.Context(), owner, in), nil) {
		return
	}
	s.audit(r, "backup_policy.updated", "backup_policy", "", map[string]any{"account": owner, "time": in.Time, "retention_days": in.RetentionDays,
		"destination": in.DestinationID, "enabled": in.Enabled})
	msg := "Backups run every day at " + in.Time + " UTC."
	if !in.Enabled {
		msg = "Scheduled backups are off."
	}
	s.renderBackups(w, r, http.StatusOK, page{Notice: msg}, nil)
}

func (s *Server) backupNow(w http.ResponseWriter, r *http.Request) {
	owner := backupOwner(r)
	n, err := s.db.BackUpNow(r.Context(), owner, time.Now())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if owner != "" {
		if n == 0 {
			s.renderBackups(w, r, http.StatusConflict, page{Error: "Nothing to back up: set your schedule first, or a backup is already waiting."}, nil)
			return
		}
		s.audit(r, "backup.started", "account", owner, nil)
		s.renderBackups(w, r, http.StatusOK, page{Notice: "Backup queued. It runs after any job already running on your server."}, nil)
		return
	}
	if n == 0 {
		s.renderBackups(w, r, http.StatusConflict, page{Error: "Nothing to back up: set the policy's destination first, or every account already has a backup waiting."}, nil)
		return
	}
	s.audit(r, "backup.started", "backup_policy", "", map[string]any{"accounts": n})
	s.renderBackups(w, r, http.StatusOK, page{Notice: strconv.Itoa(n) + " account backups queued. Each node runs one at a time."}, nil)
}

type restoreData struct {
	R    paneldb.Restorable
	Form map[string]string
}

// restorable is the backup in the path, if the viewer's account (or, for the admin, any)
// may restore it.
func (s *Server) restorable(r *http.Request) (paneldb.Restorable, error) {
	rs, err := s.db.RestorableRun(r.Context(), r.PathValue("id"))
	if owner := backupOwner(r); err == nil && owner != "" && rs.AccountID != owner {
		err = paneldb.ErrNotFound
	}
	return rs, err
}

func (s *Server) renderRestore(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string) {
	rs, err := s.restorable(r)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderBackups(w, r, http.StatusNotFound, page{Error: "That backup can't be restored: it didn't succeed, its destination was removed, or the account is gone or moving."}, nil)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	v := viewerFrom(r.Context())
	p.Title, p.Active, p.URL, p.Data = "Restore "+rs.Run.Account, v.nav("backups"), v.Base+"/backups/runs/"+rs.Run.ID+"/restore", restoreData{R: rs, Form: form}
	s.render(w, r, status, "restore", p)
}

func (s *Server) restorePage(w http.ResponseWriter, r *http.Request) {
	s.renderRestore(w, r, http.StatusOK, page{}, nil)
}

// restoreRequest queues a restore. Typing the account's username confirms it: the account's
// files and the chosen databases are replaced.
func (s *Server) restoreRequest(w http.ResponseWriter, r *http.Request) {
	rs, err := s.restorable(r)
	if err != nil {
		s.renderRestore(w, r, http.StatusNotFound, page{}, nil)
		return
	}
	r.ParseForm()
	files, dbs := r.PostFormValue("files") == "on", r.PostForm["database"]
	form := map[string]string{"files": r.PostFormValue("files")}
	for _, d := range dbs {
		form["db:"+d] = "on"
	}
	if r.PostFormValue("confirm") != rs.Run.Account {
		s.renderRestore(w, r, http.StatusUnprocessableEntity, page{Error: "Type the account's username to confirm."}, form)
		return
	}
	v := viewerFrom(r.Context())
	id, err := s.db.RequestRestore(r.Context(), rs.Run.ID, files, dbs, v.Principal.ID)
	var be paneldb.BackupError
	switch {
	case errors.As(err, &be):
		s.renderRestore(w, r, http.StatusUnprocessableEntity, page{Error: string(be)}, form)
		return
	case errors.Is(err, paneldb.ErrBusy):
		s.renderRestore(w, r, http.StatusConflict, page{Error: "The account already has a backup or restore waiting. Try again when it's done."}, form)
		return
	case errors.Is(err, paneldb.ErrNotFound):
		s.renderRestore(w, r, http.StatusNotFound, page{}, nil)
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "backup.restore_requested", "account", rs.AccountID, map[string]any{"restore": id, "backup": rs.Run.ID,
		"snapshot": rs.Run.SnapshotID, "files": files, "databases": dbs})
	s.renderBackups(w, r, http.StatusOK, page{Notice: "Restore of " + rs.Run.Account + " queued. It runs after any job already running on its server."}, nil)
}
