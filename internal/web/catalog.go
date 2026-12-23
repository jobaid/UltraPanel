package web

// Plans and feature sets: what customers buy. Editing a plan sends the new limits to the
// node of every account on it; editing a feature set changes what its customers see on
// their next page load.

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jobaid/UltraPanel/internal/paneldb"
)

type plansData struct {
	Plans       []paneldb.Plan
	FeatureSets []paneldb.FeatureSet
	Features    []string
	PHP         []string
	Form        map[string]string
	PHPForm     []string // PHP versions ticked in the plan form
	FSForm      map[string]string
	FSFeatures  []string // features ticked in the feature-set form
}

type planEditData struct {
	Plan        paneldb.Plan
	FeatureSets []paneldb.FeatureSet
	PHP         []string
	Form        map[string]string
	PHPForm     []string
}

type featureSetData struct {
	Set      paneldb.FeatureSet
	Features []string
	Form     map[string]string
	Ticked   []string
}

func (s *Server) plansPage(w http.ResponseWriter, r *http.Request) {
	s.renderPlans(w, r, http.StatusOK, page{}, plansData{})
}

func (s *Server) renderPlans(w http.ResponseWriter, r *http.Request, status int, p page, d plansData) {
	var err error
	if d.Plans, err = s.db.ListPlans(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.FeatureSets, err = s.db.ListFeatureSets(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.Form == nil {
		d.Form = map[string]string{"disk_gb": "10", "inodes": "250000", "cpu": "1", "memory_gb": "1",
			"max_domains": "10", "max_databases": "10", "max_mailboxes": "25", "mailbox_quota_mb": "2048", "max_hourly_email": "200", "max_db_connections": "0",
			"max_backup_destinations": "1", "backup_retention_days": "14", "php_max_children": "10", "max_upload_mb": "64", "redis_max_mb": "128"}
		d.PHPForm = phpChoices
	}
	if d.FSForm == nil {
		d.FSForm, d.FSFeatures = map[string]string{}, paneldb.Features
	}
	d.Features, d.PHP = paneldb.Features, phpChoices
	p.Title, p.Active = "Plans", "plans"
	p.Data = d
	s.render(w, r, status, "plans", p)
}

var planKeys = []string{"name", "description", "feature_set", "disk_gb", "inodes", "cpu", "memory_gb",
	"max_domains", "max_databases", "max_mailboxes", "mailbox_quota_mb", "max_hourly_email", "max_db_connections",
	"max_backup_destinations", "backup_retention_days", "php_max_children", "max_upload_mb", "redis_max_mb"}

// parsePlanForm reads and checks the plan form. msg is set when it isn't valid.
func parsePlanForm(r *http.Request) (form map[string]string, php []string, in paneldb.PlanInput, msg string) {
	form = map[string]string{}
	for _, k := range planKeys {
		form[k] = strings.TrimSpace(r.PostFormValue(k))
	}
	_ = r.ParseForm()
	for _, v := range phpChoices { // keep the canonical order, drop anything unknown
		if slices.Contains(r.PostForm["php"], v) {
			php = append(php, v)
		}
	}
	if php == nil {
		php = []string{}
	}
	switch {
	case !reUUID.MatchString(form["feature_set"]):
		return form, php, in, "Choose a feature set."
	case form["name"] == "" || len([]rune(form["name"])) > 64:
		return form, php, in, "Plan name is required (up to 64 characters)."
	case len(form["description"]) > 500:
		return form, php, in, "Description is too long (500 characters max)."
	}
	num := func(k string, max float64) (float64, bool) {
		f, err := strconv.ParseFloat(form[k], 64)
		return f, err == nil && f >= 0 && f <= max
	}
	diskGB, ok1 := num("disk_gb", 100_000)
	inodes, ok2 := num("inodes", 1e10)
	cpu, ok3 := num("cpu", 512)
	memGB, ok4 := num("memory_gb", 4096)
	dom, ok5 := num("max_domains", 1e6)
	dbs, ok6 := num("max_databases", 1e6)
	mbx, ok7 := num("max_mailboxes", 1e6)
	conns, ok8 := num("max_db_connections", 10_000)
	// Newer than the other limits: older forms and clients leave them out.
	for k, v := range map[string]string{"mailbox_quota_mb": "0", "max_hourly_email": "0", "max_backup_destinations": "1", "backup_retention_days": "14",
		"php_max_children": "10", "max_upload_mb": "64", "redis_max_mb": "128"} {
		if form[k] == "" {
			form[k] = v
		}
	}
	mbxMB, ok9 := num("mailbox_quota_mb", 1<<20)
	hourly, ok10 := num("max_hourly_email", 1e6)
	bdest, ok11 := num("max_backup_destinations", 100)
	bdays, ok12 := num("backup_retention_days", 3650)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9 && ok10 && ok11 && ok12) {
		return form, php, in, "Limits must be numbers of 0 or more (0 = unlimited)."
	}
	children, err1 := strconv.Atoi(form["php_max_children"])
	upload, err2 := strconv.Atoi(form["max_upload_mb"])
	redis, err3 := strconv.Atoi(form["redis_max_mb"])
	if err1 != nil || err2 != nil || err3 != nil || children < 1 || children > 200 || upload < 1 || upload > 128 || redis < minRedisMB || redis > 4096 {
		return form, php, in, "PHP processes are 1 to 200, uploads 1 to 128 MB, and Redis memory 32 to 4096 MB."
	}
	if bdays < 1 || bdest != float64(int(bdest)) || bdays != float64(int(bdays)) {
		return form, php, in, "Own backup destinations is a whole number (0 = none); backups are kept 1 to 3650 days."
	}
	in = paneldb.PlanInput{
		Name: form["name"], Description: form["description"], FeatureSetID: form["feature_set"],
		DiskMB: int64(diskGB * 1024), Inodes: int64(inodes),
		CPUMillicores: int(cpu * 1000), MemoryMB: int(memGB * 1024),
		MaxDomains: int(dom), MaxDatabases: int(dbs), MaxMailboxes: int(mbx), MaxDBConnections: int(conns),
		MailboxQuotaMB: int(mbxMB), MaxHourlyEmail: int(hourly),
		MaxBackupDestinations: int(bdest), BackupRetentionDays: int(bdays),
		PHPMaxChildren: children, MaxUploadMB: upload, RedisMaxMB: redis,
		PHPVersions: php,
	}
	return form, php, in, ""
}

func (s *Server) plansCreate(w http.ResponseWriter, r *http.Request) {
	form, php, in, msg := parsePlanForm(r)
	bad := func(msg string) {
		s.renderPlans(w, r, http.StatusUnprocessableEntity, page{Error: msg}, plansData{Form: form, PHPForm: php})
	}
	if msg != "" {
		bad(msg)
		return
	}
	id, err := s.db.CreatePlan(r.Context(), in)
	switch {
	case errors.Is(err, paneldb.ErrConflict):
		bad("A plan with that name already exists.")
		return
	case errors.Is(err, paneldb.ErrNoRef):
		bad("That feature set doesn't exist.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "plan.created", "plan", id, map[string]string{"name": form["name"]})
	s.renderPlans(w, r, http.StatusOK, page{Notice: "Plan " + form["name"] + " created."}, plansData{})
}

func (s *Server) planPage(w http.ResponseWriter, r *http.Request) {
	s.renderPlan(w, r, http.StatusOK, page{}, nil, nil)
}

func (s *Server) renderPlan(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string, php []string) {
	plan, err := s.db.PlanByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	fsets, err := s.db.ListFeatureSets(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if form == nil {
		form = map[string]string{
			"name": plan.Name, "description": plan.Description, "feature_set": plan.FeatureSetID,
			"disk_gb": trimFloat(float64(plan.DiskMB) / 1024), "inodes": strconv.FormatInt(plan.Inodes, 10),
			"cpu": trimFloat(float64(plan.CPUMillicores) / 1000), "memory_gb": trimFloat(float64(plan.MemoryMB) / 1024),
			"max_domains": strconv.Itoa(plan.MaxDomains), "max_databases": strconv.Itoa(plan.MaxDatabases),
			"max_mailboxes": strconv.Itoa(plan.MaxMailboxes), "max_db_connections": strconv.Itoa(plan.MaxDBConnections),
			"mailbox_quota_mb": strconv.Itoa(plan.MailboxQuotaMB), "max_hourly_email": strconv.Itoa(plan.MaxHourlyEmail),
			"max_backup_destinations": strconv.Itoa(plan.MaxBackupDestinations), "backup_retention_days": strconv.Itoa(plan.BackupRetentionDays),
			"php_max_children": strconv.Itoa(plan.PHPMaxChildren), "max_upload_mb": strconv.Itoa(plan.MaxUploadMB), "redis_max_mb": strconv.Itoa(plan.RedisMaxMB),
		}
		php = plan.PHPVersions
	}
	p.Title, p.Active, p.URL = "Plan "+plan.Name, "plans", "/plans/"+plan.ID
	p.Data = planEditData{Plan: plan, FeatureSets: fsets, PHP: phpChoices, Form: form, PHPForm: php}
	s.render(w, r, status, "plan", p)
}

func trimFloat(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func (s *Server) planUpdate(w http.ResponseWriter, r *http.Request) {
	form, php, in, msg := parsePlanForm(r)
	bad := func(msg string) { s.renderPlan(w, r, http.StatusUnprocessableEntity, page{Error: msg}, form, php) }
	if msg != "" {
		bad(msg)
		return
	}
	id := r.PathValue("id")
	n, err := s.db.UpdatePlan(r.Context(), id, in)
	var inUse *paneldb.PHPInUseError
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
		return
	case errors.As(err, &inUse):
		bad("Sites on this plan still use PHP " + strings.Join(inUse.Versions, ", ") + ". Keep it, or move those sites first.")
		return
	case errors.Is(err, paneldb.ErrConflict):
		bad("A plan with that name already exists.")
		return
	case errors.Is(err, paneldb.ErrNoRef):
		bad("That feature set doesn't exist.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "plan.updated", "plan", id, map[string]any{"name": in.Name, "accounts": n})
	notice := "Plan " + in.Name + " saved."
	if n > 0 {
		notice += fmt.Sprintf(" The new limits are queued for %d account%s.", n, plural(n))
	}
	s.renderPlan(w, r, http.StatusOK, page{Notice: notice}, nil, nil)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// ───────────────────────────── feature sets

func parseFeatureSetForm(r *http.Request) (form map[string]string, features []string, msg string) {
	form = map[string]string{"name": strings.TrimSpace(r.PostFormValue("name"))}
	features, ok := paneldb.CleanFeatures(r.PostForm["feature"])
	switch {
	case !ok:
		return form, features, "Unknown feature."
	case form["name"] == "" || len([]rune(form["name"])) > 64:
		return form, features, "Feature set name is required (up to 64 characters)."
	}
	return form, features, ""
}

func (s *Server) featureSetsCreate(w http.ResponseWriter, r *http.Request) {
	form, features, msg := parseFeatureSetForm(r)
	bad := func(msg string) {
		s.renderPlans(w, r, http.StatusUnprocessableEntity, page{Error: msg}, plansData{FSForm: form, FSFeatures: features})
	}
	if msg != "" {
		bad(msg)
		return
	}
	id, err := s.db.CreateFeatureSet(r.Context(), form["name"], features)
	if errors.Is(err, paneldb.ErrConflict) {
		bad("A feature set with that name already exists.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "feature_set.created", "feature_set", id, map[string]any{"name": form["name"], "features": features})
	s.renderPlans(w, r, http.StatusOK, page{Notice: "Feature set " + form["name"] + " created."}, plansData{})
}

func (s *Server) featureSetPage(w http.ResponseWriter, r *http.Request) {
	s.renderFeatureSet(w, r, http.StatusOK, page{}, nil, nil)
}

func (s *Server) renderFeatureSet(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string, ticked []string) {
	set, err := s.db.FeatureSetByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if form == nil {
		form, ticked = map[string]string{"name": set.Name}, set.Features
	}
	p.Title, p.Active, p.URL = "Feature set "+set.Name, "plans", "/feature-sets/"+set.ID
	p.Data = featureSetData{Set: set, Features: paneldb.Features, Form: form, Ticked: ticked}
	s.render(w, r, status, "featureset", p)
}

func (s *Server) featureSetUpdate(w http.ResponseWriter, r *http.Request) {
	form, features, msg := parseFeatureSetForm(r)
	bad := func(msg string) {
		s.renderFeatureSet(w, r, http.StatusUnprocessableEntity, page{Error: msg}, form, features)
	}
	if msg != "" {
		bad(msg)
		return
	}
	id := r.PathValue("id")
	err := s.db.UpdateFeatureSet(r.Context(), id, form["name"], features)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
		return
	case errors.Is(err, paneldb.ErrConflict):
		bad("A feature set with that name already exists.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "feature_set.updated", "feature_set", id, map[string]any{"name": form["name"], "features": features})
	s.renderFeatureSet(w, r, http.StatusOK, page{Notice: "Feature set " + form["name"] + " saved. Customers see the change on their next page."}, nil, nil)
}
