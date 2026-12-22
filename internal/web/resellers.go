package web

// Resellers (Phase 3, slice 4). Admins make reseller packages (how many accounts, which
// plans, how much disk to hand out) and resellers on them, at /resellers. A reseller
// signs in to /r, where the account, site and database pages work on their own accounts
// only (the OnlyReseller scope) and within their package.

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ourpanel/ourpanel/internal/auth"
	"github.com/ourpanel/ourpanel/internal/paneldb"
)

type resellersData struct {
	Resellers []paneldb.Reseller
	Packages  []paneldb.ResellerPackage
	Plans     []paneldb.Plan
	// The two forms on the page, kept when a submission is refused.
	ResellerForm map[string]string
	PackageForm  map[string]string
	PackagePlans []string
}

func (s *Server) resellersPage(w http.ResponseWriter, r *http.Request) {
	s.renderResellers(w, r, http.StatusOK, page{}, resellersData{})
}

func (s *Server) renderResellers(w http.ResponseWriter, r *http.Request, status int, p page, d resellersData) {
	var err error
	if d.Resellers, err = s.db.ListResellers(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.Packages, err = s.db.ListResellerPackages(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.Plans, err = s.db.ListPlans(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.ResellerForm == nil {
		d.ResellerForm = map[string]string{}
	}
	if d.PackageForm == nil {
		d.PackageForm = map[string]string{"max_accounts": "10", "disk_gb": "0"}
	}
	p.Title, p.Active = "Resellers", "resellers"
	p.Data = d
	s.render(w, r, status, "resellers", p)
}

// parsePackageForm reads and checks a reseller package form.
func parsePackageForm(r *http.Request) (form map[string]string, plans []string, in paneldb.ResellerPackageInput, msg string) {
	_ = r.ParseForm()
	form = map[string]string{
		"name":         cleanReason(r.PostFormValue("name")),
		"description":  cleanReason(r.PostFormValue("description")),
		"max_accounts": strings.TrimSpace(r.PostFormValue("max_accounts")),
		"disk_gb":      strings.TrimSpace(r.PostFormValue("disk_gb")),
	}
	for _, id := range r.PostForm["plan"] {
		if reUUID.MatchString(id) && !slices.Contains(plans, id) {
			plans = append(plans, id)
		}
	}
	accounts, err1 := strconv.Atoi(form["max_accounts"])
	disk, err2 := strconv.ParseFloat(form["disk_gb"], 64)
	switch {
	case form["name"] == "" || len([]rune(form["name"])) > 64:
		return form, plans, in, "Package name is required (up to 64 characters)."
	case len([]rune(form["description"])) > 200:
		return form, plans, in, "Description is too long (200 characters max)."
	case err1 != nil || accounts < 0 || accounts > 1_000_000:
		return form, plans, in, "Accounts: a whole number, 0 or more (0 = no limit)."
	case err2 != nil || disk < 0 || disk > 10_000_000:
		return form, plans, in, "Disk: a number of GB, 0 or more (0 = no limit)."
	case len(plans) == 0:
		return form, plans, in, "Choose at least one plan the reseller may sell."
	case len(plans) > 200:
		return form, plans, in, "Too many plans."
	}
	in = paneldb.ResellerPackageInput{Name: form["name"], Description: form["description"],
		MaxAccounts: accounts, MaxDiskMB: int64(disk * 1024), PlanIDs: plans}
	return form, plans, in, ""
}

func (s *Server) packagesCreate(w http.ResponseWriter, r *http.Request) {
	form, plans, in, msg := parsePackageForm(r)
	bad := func(code int, msg string) {
		s.renderResellers(w, r, code, page{Error: msg}, resellersData{PackageForm: form, PackagePlans: plans})
	}
	if msg != "" {
		bad(http.StatusUnprocessableEntity, msg)
		return
	}
	id, err := s.db.CreateResellerPackage(r.Context(), in)
	switch {
	case errors.Is(err, paneldb.ErrConflict):
		bad(http.StatusConflict, "A package with that name already exists.")
		return
	case errors.Is(err, paneldb.ErrNoSuchPlan):
		bad(http.StatusUnprocessableEntity, "Choose plans from the list.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "reseller_package.created", "reseller_package", id, map[string]any{"name": in.Name,
		"max_accounts": in.MaxAccounts, "max_disk_mb": in.MaxDiskMB, "plans": len(in.PlanIDs)})
	s.renderResellers(w, r, http.StatusOK, page{Notice: "Package " + in.Name + " created."}, resellersData{})
}

type packageData struct {
	Package paneldb.ResellerPackage
	Plans   []paneldb.Plan
	Form    map[string]string
	Ticked  []string
}

func (s *Server) packagePage(w http.ResponseWriter, r *http.Request) {
	s.renderPackage(w, r, http.StatusOK, page{}, nil, nil)
}

func (s *Server) renderPackage(w http.ResponseWriter, r *http.Request, status int, p page, form map[string]string, ticked []string) {
	pkg, err := s.db.ResellerPackageByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	plans, err := s.db.ListPlans(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if form == nil {
		form = map[string]string{"name": pkg.Name, "description": pkg.Description,
			"max_accounts": strconv.Itoa(pkg.MaxAccounts), "disk_gb": trimFloat(float64(pkg.MaxDiskMB) / 1024)}
		ticked = pkg.PlanIDs
	}
	p.Title, p.Active, p.URL = "Package "+pkg.Name, "resellers", "/reseller-packages/"+pkg.ID
	p.Data = packageData{Package: pkg, Plans: plans, Form: form, Ticked: ticked}
	s.render(w, r, status, "rpackage", p)
}

func (s *Server) packageUpdate(w http.ResponseWriter, r *http.Request) {
	form, plans, in, msg := parsePackageForm(r)
	if msg != "" {
		s.renderPackage(w, r, http.StatusUnprocessableEntity, page{Error: msg}, form, plans)
		return
	}
	id := r.PathValue("id")
	err := s.db.UpdateResellerPackage(r.Context(), id, in)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
		return
	case errors.Is(err, paneldb.ErrConflict):
		s.renderPackage(w, r, http.StatusConflict, page{Error: "A package with that name already exists."}, form, plans)
		return
	case errors.Is(err, paneldb.ErrNoSuchPlan):
		s.renderPackage(w, r, http.StatusUnprocessableEntity, page{Error: "Choose plans from the list."}, form, plans)
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "reseller_package.updated", "reseller_package", id, map[string]any{"name": in.Name,
		"max_accounts": in.MaxAccounts, "max_disk_mb": in.MaxDiskMB, "plans": len(in.PlanIDs)})
	s.renderPackage(w, r, http.StatusOK, page{Notice: "Package saved. Resellers above the new limits keep their accounts but can't add more."}, nil, nil)
}

func (s *Server) resellersCreate(w http.ResponseWriter, r *http.Request) {
	form := map[string]string{
		"username": strings.ToLower(strings.TrimSpace(r.PostFormValue("username"))),
		"email":    strings.TrimSpace(r.PostFormValue("email")),
		"package":  r.PostFormValue("package"),
	}
	bad := func(code int, msg string) {
		s.renderResellers(w, r, code, page{Error: msg}, resellersData{ResellerForm: form})
	}
	switch {
	case !reUsername.MatchString(form["username"]):
		bad(http.StatusUnprocessableEntity, "Username: 3–31 characters, lowercase letters and digits, starting with a letter.")
		return
	case !reEmail.MatchString(form["email"]):
		bad(http.StatusUnprocessableEntity, "Enter a valid email address.")
		return
	case !reUUID.MatchString(form["package"]):
		bad(http.StatusUnprocessableEntity, "Choose a package.")
		return
	}
	password := auth.GeneratePassword()
	hash, err := auth.HashPassword(password)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	id, err := s.db.CreateReseller(r.Context(), form["username"], form["email"], hash, form["package"])
	switch {
	case errors.Is(err, paneldb.ErrConflict):
		bad(http.StatusConflict, "That username is already taken.")
		return
	case errors.Is(err, paneldb.ErrNoRef):
		bad(http.StatusUnprocessableEntity, "That package doesn't exist.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "reseller.created", "principal", id, map[string]string{"username": form["username"]})
	s.renderResellers(w, r, http.StatusOK, page{
		Notice: "Reseller " + form["username"] + " created.",
		Secret: &secret{Label: "Initial password for " + form["username"], Value: password,
			Hint: "Give it to the reseller securely, with the sign-in address " + s.uiBase() + "/login. It isn't shown again."},
	}, resellersData{})
}

type resellerData struct {
	R        paneldb.Reseller
	Accounts []paneldb.Account
	Packages []paneldb.ResellerPackage
	Events   []paneldb.AuditEvent
}

func (s *Server) resellerPage(w http.ResponseWriter, r *http.Request) {
	s.renderReseller(w, r, http.StatusOK, page{})
}

func (s *Server) renderReseller(w http.ResponseWriter, r *http.Request, status int, p page) {
	rs, err := s.db.ResellerByID(r.Context(), r.PathValue("id"))
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := resellerData{R: rs}
	if d.Accounts, err = s.db.ListAccounts(r.Context(), paneldb.OnlyReseller(rs.ID)); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.Packages, err = s.db.ListResellerPackages(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.Events, err = s.db.ListAudit(r.Context(), paneldb.AuditFilter{TargetID: rs.ID, Limit: 10}); err != nil {
		s.serverError(w, r, err)
		return
	}
	p.Title, p.Active, p.URL = "Reseller "+rs.Username, "resellers", "/resellers/"+rs.ID
	p.Data = d
	s.render(w, r, status, "reseller", p)
}

func (s *Server) resellerSetPackage(w http.ResponseWriter, r *http.Request) {
	id, pkg := r.PathValue("id"), r.PostFormValue("package")
	before, err := s.db.ResellerByID(r.Context(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	err = s.db.SetResellerPackage(r.Context(), id, pkg)
	switch {
	case errors.Is(err, paneldb.ErrNotFound):
		http.NotFound(w, r)
		return
	case errors.Is(err, paneldb.ErrNoRef):
		s.renderReseller(w, r, http.StatusUnprocessableEntity, page{Error: "Choose a package."})
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	if pkg == before.PackageID {
		s.renderReseller(w, r, http.StatusOK, page{Notice: "The reseller is already on " + before.Package + "."})
		return
	}
	after, err := s.db.ResellerByID(r.Context(), id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "reseller.package_changed", "principal", id, map[string]string{"from": before.Package, "to": after.Package})
	s.renderReseller(w, r, http.StatusOK, page{Notice: "Moved to " + after.Package + ". Accounts above its limits stay; new ones must fit."})
}

func (s *Server) resellerSetStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	enable := r.PostFormValue("status") == "active"
	err := s.db.SetResellerEnabled(r.Context(), id, enable)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if enable {
		s.audit(r, "reseller.enabled", "principal", id, nil)
		s.renderReseller(w, r, http.StatusOK, page{Notice: "Reseller turned on. They can sign in again."})
		return
	}
	s.audit(r, "reseller.disabled", "principal", id, nil)
	s.renderReseller(w, r, http.StatusOK, page{Notice: "Reseller turned off and signed out; their API tokens stop working. " +
		"Their customers' accounts keep running, and you can still manage them."})
}

func (s *Server) resellerPassword(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	password := auth.GeneratePassword()
	hash, err := auth.HashPassword(password)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	err = s.db.ResetResellerPassword(r.Context(), id, hash)
	if errors.Is(err, paneldb.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rs, err := s.db.ResellerByID(r.Context(), id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "reseller.password_reset", "principal", id, map[string]string{"username": rs.Username})
	s.renderReseller(w, r, http.StatusOK, page{
		Notice: "New password set. " + rs.Username + " was signed out everywhere.",
		Secret: &secret{Label: "New password for " + rs.Username, Value: password,
			Hint: "Give it to the reseller securely. It isn't shown again."},
	})
}

// ───────────────────────────── the reseller's own area

type resellerHomeData struct {
	R     *paneldb.Reseller
	Plans []paneldb.Plan
	// DiskLeftMB is what the package has left to hand out (-1 = no limit).
	DiskLeftMB int64
	Suspended  int
}

func (s *Server) resellerHome(w http.ResponseWriter, r *http.Request) {
	v := viewerFrom(r.Context())
	plans, err := s.planChoices(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	accts, err := s.db.ListAccounts(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := resellerHomeData{R: v.Reseller, Plans: plans, DiskLeftMB: -1}
	if v.Reseller.MaxDiskMB > 0 {
		d.DiskLeftMB = max(v.Reseller.MaxDiskMB-v.Reseller.DiskMB, 0)
	}
	for _, a := range accts {
		if a.Status == "suspended" {
			d.Suspended++
		}
	}
	s.render(w, r, http.StatusOK, "rhome", page{Title: "Overview", Active: "r", Data: d})
}
