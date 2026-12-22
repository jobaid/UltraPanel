//go:build integration

package web

import (
	"context"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jobaid/UltraPanel/internal/auth"
)

var reH1Overview = regexp.MustCompile(`<h1>Overview</h1>`)

func TestIntegrationResellers(t *testing.T) {
	db, srv := setup(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	one := func(q string, args ...any) string {
		t.Helper()
		var s string
		must(db.Pool.QueryRow(ctx, q, args...).Scan(&s))
		return s
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		must(db.Pool.QueryRow(ctx, q, args...).Scan(&n))
		return n
	}
	accountID := func(username string) string {
		t.Helper()
		return one(`SELECT a.id::text FROM accounts a JOIN principals p ON p.id = a.principal_id WHERE p.username = $1`, username)
	}
	expect := func(what string, code int, body string, wantCode int, wantText string) {
		t.Helper()
		if code != wantCode || !strings.Contains(html.UnescapeString(body), wantText) {
			t.Fatalf("%s → %d, want %d with %q", what, code, wantCode, wantText)
		}
	}

	hash, _ := auth.HashPassword("reseller-admin-pass-1")
	adminID, err := db.CreateAdmin(ctx, "admin", "admin@example.net", hash)
	must(err)
	web1, _, err := db.AddNode(ctx, "web1.example.net", "web1.example.net:7443", []string{"web", "db"}, adminID, 0)
	must(err)
	_, err = db.Pool.Exec(ctx, `UPDATE nodes SET status = 'ready' WHERE id = $1`, web1)
	must(err)

	admin := newClient(t, srv.URL)
	if code, _ := admin.post("/login", url.Values{"username": {"admin"}, "password": {"reseller-admin-pass-1"}}, nil); code != 200 {
		t.Fatalf("admin sign-in → %d", code)
	}
	_, body := admin.get("/plans")
	csrf := first(t, reCSRF, body)
	fs := one(`SELECT id::text FROM feature_sets WHERE name = 'default'`)
	for name, disk := range map[string]string{"Small": "10", "Big": "20", "Huge": "0", "Other": "5"} {
		if code, _ := admin.post("/plans", url.Values{"csrf_token": {csrf}, "name": {name}, "feature_set": {fs}, "disk_gb": {disk},
			"inodes": {"0"}, "cpu": {"1"}, "memory_gb": {"1"}, "max_domains": {"5"}, "max_databases": {"5"},
			"max_mailboxes": {"0"}, "max_db_connections": {"10"}, "php": {"8.4"}}, nil); code != 200 {
			t.Fatalf("plan %s → %d", name, code)
		}
	}
	small, big := one(`SELECT id::text FROM plans WHERE name = 'Small'`), one(`SELECT id::text FROM plans WHERE name = 'Big'`)
	huge, other := one(`SELECT id::text FROM plans WHERE name = 'Huge'`), one(`SELECT id::text FROM plans WHERE name = 'Other'`)

	// ── packages: validation, create, duplicates
	pkg := func(name, accounts, disk string, plans ...string) url.Values {
		return url.Values{"csrf_token": {csrf}, "name": {name}, "max_accounts": {accounts}, "disk_gb": {disk}, "plan": plans}
	}
	code, body := admin.post("/reseller-packages", pkg("No plans", "3", "30"), nil)
	expect("package without plans", code, body, 422, "at least one plan")
	code, body = admin.post("/reseller-packages", pkg("Bad", "-1", "30", small), nil)
	expect("negative accounts", code, body, 422, "Accounts: a whole number")
	code, body = admin.post("/reseller-packages", pkg("Bad", "3", "lots", small), nil)
	expect("bad disk", code, body, 422, "Disk: a number of GB")
	code, body = admin.post("/reseller-packages", pkg("Bad", "3", "30", "00000000-0000-0000-0000-000000000000"), nil)
	expect("unknown plan", code, body, 422, "Choose plans from the list")
	code, body = admin.post("/reseller-packages", pkg("Reseller S", "3", "30", small, big, huge), nil)
	expect("create package", code, body, 200, "Package Reseller S created")
	code, body = admin.post("/reseller-packages", pkg("reseller s", "3", "30", small), nil)
	expect("duplicate package", code, body, 200, "Package reseller s created") // names are case-sensitive, like plans
	code, body = admin.post("/reseller-packages", pkg("Reseller S", "3", "30", small), nil)
	expect("duplicate package name", code, body, 409, "already exists")
	pkgS := one(`SELECT id::text FROM reseller_packages WHERE name = 'Reseller S'`)
	code, body = admin.post("/reseller-packages", pkg("Open", "0", "0", small), nil)
	expect("unlimited package", code, body, 200, "created")
	pkgOpen := one(`SELECT id::text FROM reseller_packages WHERE name = 'Open'`)

	// ── resellers: create, validation
	code, body = admin.post("/resellers", url.Values{"csrf_token": {csrf}, "username": {"hostco"}, "email": {"ops@hostco.example"}, "package": {pkgS}}, nil)
	expect("create reseller", code, body, 200, "Reseller hostco created")
	hostcoPW := first(t, reSecret, body)
	code, body = admin.post("/resellers", url.Values{"csrf_token": {csrf}, "username": {"hostco"}, "email": {"x@y.example"}, "package": {pkgS}}, nil)
	expect("duplicate reseller", code, body, 409, "already taken")
	code, body = admin.post("/resellers", url.Values{"csrf_token": {csrf}, "username": {"admin"}, "email": {"x@y.example"}, "package": {pkgS}}, nil)
	expect("reseller named like the admin", code, body, 409, "already taken")
	code, body = admin.post("/resellers", url.Values{"csrf_token": {csrf}, "username": {"other"}, "email": {"x@y.example"}, "package": {"00000000-0000-0000-0000-000000000000"}}, nil)
	expect("unknown package", code, body, 422, "package doesn't exist")
	code, body = admin.post("/resellers", url.Values{"csrf_token": {csrf}, "username": {"rival"}, "email": {"ops@rival.example"}, "package": {pkgOpen}}, nil)
	expect("create rival", code, body, 200, "Reseller rival created")
	rivalPW := first(t, reSecret, body)
	hostcoID := one(`SELECT id::text FROM principals WHERE username = 'hostco'`)
	if k := one(`SELECT kind FROM principals WHERE id = $1`, hostcoID); k != "reseller" {
		t.Fatalf("hostco is a %s", k)
	}

	// ── signing in: resellers land on /r and can't open the admin or customer areas
	hostco := newClient(t, srv.URL)
	code, body = hostco.post("/login", url.Values{"username": {"hostco"}, "password": {hostcoPW}}, nil)
	expect("reseller sign-in", code, body, 200, "Plans you can sell")
	if !strings.Contains(body, "Small") || strings.Contains(body, "Other") {
		t.Fatal("the overview should list the package's plans only")
	}
	for _, path := range []string{"/", "/accounts", "/resellers", "/audit", "/billing", "/my", "/my/sites"} {
		if _, body := hostco.get(path); !reH1Overview.MatchString(body) {
			t.Fatalf("reseller GET %s wasn't sent to their overview", path)
		}
	}
	_, body = hostco.get("/r/accounts")
	rcsrf := first(t, reCSRF, body)
	if strings.Contains(body, `name="node"`) {
		t.Fatal("resellers don't pick the node")
	}
	if strings.Contains(body, ">Other<") {
		t.Fatal("the plan list offers a plan outside the package")
	}
	if code, _ := hostco.post("/accounts", url.Values{"csrf_token": {rcsrf}, "username": {"sneaky"}, "email": {"s@x.example"}, "plan": {small}, "node": {web1}}, nil); count(`SELECT count(*) FROM principals WHERE username = 'sneaky'`) != 0 {
		t.Fatalf("reseller created an account through the admin route (%d)", code)
	}

	// ── creating accounts within the package
	create := func(c *client, csrf, username, plan string) (int, string) {
		t.Helper()
		return c.post("/r/accounts", url.Values{"csrf_token": {csrf}, "username": {username}, "email": {username + "@cust.example"}, "plan": {plan}}, nil)
	}
	code, body = create(hostco, rcsrf, "cother", other)
	expect("plan outside the package", code, body, 422, "doesn't include that plan")
	code, body = create(hostco, rcsrf, "chuge", huge)
	expect("unlimited-disk plan in a disk-capped package", code, body, 409, "disk doesn't fit")
	code, body = create(hostco, rcsrf, "cone", small)
	expect("first account", code, body, 200, "Account cone created")
	conePW := first(t, reSecret, body)
	code, body = create(hostco, rcsrf, "ctwo", big)
	expect("second account", code, body, 200, "Account ctwo created")
	code, body = create(hostco, rcsrf, "cthree", small)
	expect("over the disk allowance (10+20+10 > 30)", code, body, 409, "disk doesn't fit")
	cone, ctwo := accountID("cone"), accountID("ctwo")
	if r := one(`SELECT coalesce(reseller_id::text, '') FROM accounts WHERE id = $1`, cone); r != hostcoID {
		t.Fatalf("cone's reseller = %q", r)
	}
	if n := one(`SELECT node_id::text FROM accounts WHERE id = $1`, cone); n != web1 {
		t.Fatal("the account should go to the ready web node")
	}
	// the account cap: no disk limit, two accounts allowed
	code, body = admin.post("/reseller-packages/"+pkgS, pkg("Reseller S", "2", "0", small, big, huge), nil)
	expect("lower the package", code, body, 200, "Package saved")
	code, body = create(hostco, rcsrf, "cthree", small)
	expect("over the account cap", code, body, 409, "accounts are all in use")
	if _, body := hostco.get("/r/accounts"); !strings.Contains(body, "All the accounts in your package are in use") {
		t.Fatal("the accounts page should say the package is full")
	}
	code, body = admin.post("/reseller-packages/"+pkgS, pkg("Reseller S", "3", "0", small, big, huge), nil)
	expect("raise the package", code, body, 200, "Package saved")
	code, body = create(hostco, rcsrf, "cthree", small)
	expect("third account", code, body, 200, "Account cthree created")
	cthree := accountID("cthree")

	// ── isolation: the provider's own accounts and another reseller's
	code, body = admin.post("/accounts", url.Values{"csrf_token": {csrf}, "username": {"solo"}, "email": {"solo@example.net"}, "plan": {other}, "node": {web1}}, nil)
	expect("admin's own account", code, body, 200, "Account solo created")
	solo := accountID("solo")
	rival := newClient(t, srv.URL)
	if code, _ := rival.post("/login", url.Values{"username": {"rival"}, "password": {rivalPW}}, nil); code != 200 {
		t.Fatal("rival sign-in")
	}
	_, body = rival.get("/r/accounts")
	vcsrf := first(t, reCSRF, body)
	code, body = create(rival, vcsrf, "rvone", small)
	expect("rival's account", code, body, 200, "Account rvone created")
	rvone := accountID("rvone")

	_, body = hostco.get("/r/accounts")
	for _, u := range []string{"cone", "ctwo", "cthree"} {
		if !strings.Contains(body, ">"+u+"<") {
			t.Fatalf("hostco's list misses %s", u)
		}
	}
	for _, u := range []string{"solo", "rvone"} {
		if strings.Contains(body, u) {
			t.Fatalf("hostco's list shows %s", u)
		}
	}
	for _, foreign := range []string{solo, rvone} {
		if code, _ := hostco.get("/r/accounts/" + foreign); code != 404 {
			t.Fatalf("hostco opened a foreign account → %d", code)
		}
		for _, action := range []string{"suspend", "unsuspend", "plan", "password", "terminate"} {
			if code, _ := hostco.post("/r/accounts/"+foreign+"/"+action, url.Values{"csrf_token": {rcsrf}, "plan": {small}, "confirm": {"solo"}, "reason": {"x"}}, nil); code != 404 {
				t.Fatalf("hostco %s on a foreign account → %d", action, code)
			}
		}
		code, body = hostco.post("/r/sites", url.Values{"csrf_token": {rcsrf}, "account": {foreign}, "domain": {"stolen.example"}, "php": {"8.4"}}, nil)
		expect("site on a foreign account", code, body, 422, "account doesn't exist")
		code, _ = hostco.post("/r/databases", url.Values{"csrf_token": {rcsrf}, "account": {foreign}, "name": {"stolen"}}, nil)
		if code != 422 {
			t.Fatalf("database on a foreign account → %d", code)
		}
		code, _ = hostco.post("/r/databases/users", url.Values{"csrf_token": {rcsrf}, "account": {foreign}, "user": {"stolen"}}, nil)
		if code != 422 {
			t.Fatalf("database user on a foreign account → %d", code)
		}
	}
	if n := count(`SELECT count(*) FROM domains WHERE name = 'stolen.example'`) + count(`SELECT count(*) FROM databases WHERE name LIKE '%stolen'`) +
		count(`SELECT count(*) FROM database_users WHERE username LIKE '%stolen'`); n != 0 {
		t.Fatalf("%d resources were created on foreign accounts", n)
	}
	// sites and databases on their own accounts work, and stay theirs
	code, body = hostco.post("/r/sites", url.Values{"csrf_token": {rcsrf}, "account": {cone}, "domain": {"cone-shop.example"}, "php": {"8.4"}, "www": {"on"}}, nil)
	expect("site on their account", code, body, 200, "Site cone-shop.example added")
	code, body = hostco.post("/r/databases", url.Values{"csrf_token": {rcsrf}, "account": {cone}, "name": {"shop"}}, nil)
	expect("database on their account", code, body, 200, "added")
	code, body = hostco.post("/r/databases/users", url.Values{"csrf_token": {rcsrf}, "account": {cone}, "user": {"app"}}, nil)
	expect("database user on their account", code, body, 200, "added")
	siteID := one(`SELECT id::text FROM domains WHERE name = 'cone-shop.example'`)
	if _, body := rival.get("/r/sites"); strings.Contains(body, "cone-shop.example") {
		t.Fatal("rival sees hostco's site")
	}
	if _, body := rival.get("/r/databases"); strings.Contains(body, "_shop") {
		t.Fatal("rival sees hostco's database")
	}
	if code, _ := rival.post("/r/sites/"+siteID+"/delete", url.Values{"csrf_token": {vcsrf}}, nil); code != 404 {
		t.Fatalf("rival deleted hostco's site → %d", code)
	}
	if _, body := admin.get("/sites"); !strings.Contains(body, "cone-shop.example") {
		t.Fatal("admins see every site")
	}
	if _, body := admin.get("/accounts"); !strings.Contains(body, "<td>hostco</td>") || !strings.Contains(body, "<td>rival</td>") {
		t.Fatal("the admin's account list should name the reseller")
	}

	// ── suspensions: a reseller lifts only their own
	code, body = hostco.post("/r/accounts/"+cone+"/suspend", url.Values{"csrf_token": {rcsrf}, "reason": {"Unpaid"}}, nil)
	expect("reseller suspends", code, body, 200, "Account suspended")
	if by := one(`SELECT suspended_by FROM accounts WHERE id = $1`, cone); by != "reseller" {
		t.Fatalf("suspended_by = %s", by)
	}
	if _, body := admin.get("/accounts/" + cone); !strings.Contains(body, "Suspended by its reseller: Unpaid") {
		t.Fatal("the admin should see who suspended it")
	}
	code, body = hostco.post("/r/accounts/"+cone+"/unsuspend", url.Values{"csrf_token": {rcsrf}}, nil)
	expect("reseller lifts their suspension", code, body, 200, "Suspension lifted")
	code, body = admin.post("/accounts/"+cone+"/suspend", url.Values{"csrf_token": {csrf}, "reason": {"Abuse report"}}, nil)
	expect("admin suspends", code, body, 200, "Account suspended")
	code, body = hostco.post("/r/accounts/"+cone+"/unsuspend", url.Values{"csrf_token": {rcsrf}}, nil)
	expect("reseller lifts the provider's suspension", code, body, 409, "only they can change it or lift")
	if strings.Contains(body, "Lift suspension</button>") || strings.Contains(body, "Terminate account</button>") {
		t.Fatal("the reseller's page of a frozen account shouldn't offer changes")
	}
	// Frozen: nothing about the account can change through the reseller, so an abuse
	// case's data can't be deleted and the suspension can't be sidestepped.
	coneDB := one(`SELECT id::text FROM databases WHERE account_id = $1`, cone)
	coneUser := one(`SELECT id::text FROM database_users WHERE account_id = $1`, cone)
	for path, form := range map[string]url.Values{
		"/r/accounts/" + cone + "/terminate":           {"confirm": {"cone"}},
		"/r/accounts/" + cone + "/plan":                {"plan": {big}},
		"/r/accounts/" + cone + "/password":            {},
		"/r/accounts/" + cone + "/suspend":             {"reason": {"mine now"}},
		"/r/sites":                                     {"account": {cone}, "domain": {"new.example"}, "php": {"8.4"}},
		"/r/sites/" + siteID + "/delete":               {},
		"/r/databases":                                 {"account": {cone}, "name": {"new"}},
		"/r/databases/" + coneDB + "/delete":           {},
		"/r/databases/users":                           {"account": {cone}, "user": {"new"}},
		"/r/databases/users/" + coneUser + "/password": {},
		"/r/databases/users/" + coneUser + "/delete":   {},
	} {
		form.Set("csrf_token", rcsrf)
		code, body := hostco.post(path, form, nil)
		expect("frozen account: "+path, code, body, 409, "only they can change it")
	}
	if st := one(`SELECT status FROM accounts WHERE id = $1`, cone); st != "suspended" {
		t.Fatalf("status %s", st)
	}
	code, body = admin.post("/accounts/"+cone+"/unsuspend", url.Values{"csrf_token": {csrf}}, nil)
	expect("admin lifts", code, body, 200, "Suspension lifted")
	if by := one(`SELECT coalesce(suspended_by, '') FROM accounts WHERE id = $1`, cone); by != "" {
		t.Fatalf("suspended_by left as %q", by)
	}

	// ── plan changes within the package
	code, body = hostco.post("/r/accounts/"+cone+"/plan", url.Values{"csrf_token": {rcsrf}, "plan": {other}}, nil)
	expect("move outside the package", code, body, 422, "doesn't include that plan")
	code, body = hostco.post("/r/accounts/"+cone+"/plan", url.Values{"csrf_token": {rcsrf}, "plan": {big}}, nil)
	expect("upgrade", code, body, 200, "Moved from Small to Big")
	// a disk allowance below what is handed out (20+20+10 = 50 > 30): no upgrades, downgrades still work
	code, body = admin.post("/reseller-packages/"+pkgS, pkg("Reseller S", "3", "30", small, big, huge), nil)
	expect("cap disk", code, body, 200, "Package saved")
	code, body = hostco.post("/r/accounts/"+cthree+"/plan", url.Values{"csrf_token": {rcsrf}, "plan": {big}}, nil)
	expect("upgrade over the allowance", code, body, 409, "disk doesn't fit")
	code, body = hostco.post("/r/accounts/"+ctwo+"/plan", url.Values{"csrf_token": {rcsrf}, "plan": {small}}, nil)
	expect("downgrade over the allowance", code, body, 200, "Moved from Big to Small")
	// admins aren't bound by the package
	code, body = admin.post("/accounts/"+cthree+"/plan", url.Values{"csrf_token": {csrf}, "plan": {other}}, nil)
	expect("admin moves a reseller's account anywhere", code, body, 200, "Moved from Small to Other")

	// ── new password and terminate
	code, body = hostco.post("/r/accounts/"+ctwo+"/password", url.Values{"csrf_token": {rcsrf}}, nil)
	expect("new customer password", code, body, 200, "New password set")
	code, body = hostco.post("/r/accounts/"+cthree+"/terminate", url.Values{"csrf_token": {rcsrf}, "confirm": {"cthree"}}, nil)
	expect("terminate", code, body, 200, "Account cthree terminated")
	if strings.Contains(body, "cthree</a>") {
		t.Fatal("a terminated account is still listed")
	}
	if _, body := hostco.get("/r"); !strings.Contains(body, "You can add 1 more account") {
		t.Fatal("termination should free a place in the package")
	}

	// ── the customers of a reseller use /my as usual
	customer := newClient(t, srv.URL)
	if code, body := customer.post("/login", url.Values{"username": {"cone"}, "password": {conePW}}, nil); code != 200 || !strings.Contains(body, "Your hosting") {
		t.Fatalf("customer sign-in → %d", code)
	}

	// ── turning a reseller off signs them out; their customers keep working
	idle := newClient(t, srv.URL) // a second session that isn't used while they're off
	if code, _ := idle.post("/login", url.Values{"username": {"hostco"}, "password": {hostcoPW}}, nil); code != 200 {
		t.Fatalf("second session → %d", code)
	}
	code, body = admin.post("/resellers/"+hostcoID+"/status", url.Values{"csrf_token": {csrf}, "status": {"disabled"}}, nil)
	expect("turn hostco off", code, body, 200, "Reseller turned off")
	if _, body := hostco.get("/r"); !strings.Contains(body, "Sign in to UltraPanel") {
		t.Fatal("a turned-off reseller is still signed in")
	}
	if code, _ := newClient(t, srv.URL).post("/login", url.Values{"username": {"hostco"}, "password": {hostcoPW}}, nil); code != 401 {
		t.Fatalf("a turned-off reseller signed in → %d", code)
	}
	if code, body := customer.get("/my"); code != 200 || !strings.Contains(body, "Your hosting") {
		t.Fatal("the reseller's customer lost access")
	}
	code, body = admin.post("/resellers/"+hostcoID+"/status", url.Values{"csrf_token": {csrf}, "status": {"active"}}, nil)
	expect("turn hostco on", code, body, 200, "turned on")
	if _, body := idle.get("/r"); !strings.Contains(body, "Sign in to UltraPanel") {
		t.Fatal("an old session came back when the reseller was turned on again")
	}
	code, body = admin.post("/resellers/"+hostcoID+"/password", url.Values{"csrf_token": {csrf}}, nil)
	expect("new reseller password", code, body, 200, "New password set")
	hostcoPW = first(t, reSecret, body)
	if code, body := hostco.post("/login", url.Values{"username": {"hostco"}, "password": {hostcoPW}}, nil); code != 200 || !strings.Contains(body, "Plans you can sell") {
		t.Fatalf("hostco signs in again → %d", code)
	}
	code, body = admin.post("/resellers/"+hostcoID+"/package", url.Values{"csrf_token": {csrf}, "package": {pkgOpen}}, nil)
	expect("change package", code, body, 200, "Moved to Open")
	if _, body := admin.get("/resellers/" + hostcoID); !strings.Contains(body, "cone") || !strings.Contains(body, "reseller.package_changed") {
		t.Fatal("the reseller page should list their accounts and history")
	}
	if _, body := admin.get("/resellers"); !strings.Contains(body, "hostco") || !strings.Contains(body, "Open") {
		t.Fatal("the resellers page")
	}

	// ── API: a reseller token acts on their accounts and package only
	_, body = hostco.get("/r/security")
	rcsrf = first(t, reCSRF, body)
	code, body = hostco.post("/r/security/tokens", url.Values{"csrf_token": {rcsrf}, "name": {"billing script"}, "mode": {"full"},
		"expires": {"90"}, "scope": {"accounts", "plans", "domains"}}, nil)
	expect("reseller token", code, body, 200, "op_")
	api := apiClient{t: t, base: srv.URL, token: first(t, reSecret, body)}
	if me := api.want(200, "GET", "/me", nil); me["kind"] != "reseller" {
		t.Fatalf("me = %v", me)
	}
	list := api.want(200, "GET", "/accounts", nil)["accounts"].([]any)
	names := []string{}
	for _, a := range list {
		names = append(names, a.(map[string]any)["username"].(string))
	}
	if strings.Join(names, ",") != "ctwo,cone" {
		t.Fatalf("API accounts = %v", names)
	}
	plans := api.want(200, "GET", "/plans", nil)["plans"].([]any)
	if len(plans) != 1 || plans[0].(map[string]any)["name"] != "Small" {
		t.Fatalf("API plans = %v (the Open package has Small only)", plans)
	}
	if _, ok := plans[0].(map[string]any)["accounts"]; ok {
		t.Fatal("resellers shouldn't see how many accounts the provider has on a plan")
	}
	api.want(422, "POST", "/accounts", map[string]string{"username": "capi", "email": "c@api.example", "plan": big})
	made := api.want(201, "POST", "/accounts", map[string]string{"username": "capi", "email": "c@api.example", "plan": small, "node": "ignored"})
	if r := one(`SELECT coalesce(reseller_id::text, '') FROM accounts WHERE id = $1`, made["id"]); r != hostcoID {
		t.Fatal("an API-made account should be the reseller's")
	}
	code, body = admin.post("/sites", url.Values{"csrf_token": {csrf}, "account": {solo}, "domain": {"solo.example"}, "php": {"8.4"}}, nil)
	expect("the provider's own site", code, body, 200, "Site solo.example added")
	api.want(404, "GET", "/accounts/"+solo, nil)
	api.want(404, "POST", "/accounts/"+rvone+"/suspend", map[string]string{"reason": "x"})
	api.want(404, "DELETE", "/accounts/"+solo, nil)
	if sites := api.want(200, "GET", "/sites?account="+solo, nil)["sites"].([]any); len(sites) != 0 {
		t.Fatalf("?account= showed a foreign account's sites: %v", sites)
	}
	if sites := api.want(200, "GET", "/sites", nil)["sites"].([]any); len(sites) != 1 {
		t.Fatalf("reseller sites = %v", sites)
	}
	api.want(422, "POST", "/sites", map[string]any{"account": solo, "domain": "api-stolen.example", "php": "8.4"})
	if one(`SELECT status FROM accounts WHERE id = $1`, solo) != "provisioning" || count(`SELECT count(*) FROM domains WHERE name = 'api-stolen.example'`) != 0 {
		t.Fatal("the API changed a foreign account")
	}

	// ── audit: resellers' changes are theirs
	if n := count(`SELECT count(*) FROM audit_log WHERE actor_id = $1 AND action = 'account.created'`, hostcoID); n != 4 {
		t.Fatalf("hostco created %d accounts in the audit log, want 4", n)
	}
	if n := count(`SELECT count(*) FROM audit_log WHERE action LIKE 'reseller%'`); n < 7 {
		t.Fatalf("only %d reseller admin actions audited", n)
	}
}
