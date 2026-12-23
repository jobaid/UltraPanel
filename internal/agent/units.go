package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jobaid/UltraPanel/internal/webstack"
)

// Each tenant's containers: PHP-FPM for every PHP version its sites use, and Redis if the
// account has it on. Rootless Podman under the tenant's own service manager.

func (r *SiteReconciler) unitsFile() string { return filepath.Join(r.StateDir, "units.json") }

// loadUnits reads which units each tenant has, by uid.
func (r *SiteReconciler) loadUnits() (map[uint32][]string, error) {
	units := map[uint32][]string{}
	b, err := os.ReadFile(r.unitsFile())
	if err == nil {
		return units, json.Unmarshal(b, &units)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Before ADR-033 this file held PHP versions, each a LiteSpeed container. Knowing them
	// here is what gets them stopped and removed once the new ones run.
	b, err = os.ReadFile(filepath.Join(r.StateDir, "php-units.json"))
	if errors.Is(err, os.ErrNotExist) {
		return units, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &units); err != nil {
		return nil, err
	}
	for uid, versions := range units {
		for i, v := range versions {
			units[uid][i] = "lsphp" + webstack.PHPTag(v)
		}
	}
	return units, nil
}

func (r *SiteReconciler) saveUnits(units map[uint32][]string) error {
	b, _ := json.Marshal(units)
	return writeState(r.unitsFile(), b)
}

// userSystemctl is the start of a command for the tenant's own service manager.
func userSystemctl(uid uint32) []string {
	return []string{"runuser", "-u", fmt.Sprintf("t%d", uid), "--", "env",
		fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", uid), "systemctl", "--user"}
}

// Not systemctl -M: it hands its output pipes to the system bus, and SELinux doesn't let
// the bus receive a service's pipes.
func (r *SiteReconciler) systemctl(ctx context.Context, uid uint32, args ...string) error {
	return r.run(ctx, append(userSystemctl(uid), args...)...)
}

type unit struct {
	name, confFile string
	conf, data     []byte
	socket         string // what must be there once it runs
}

// wantUnits renders the containers an account needs for its sites. Redis comes first.
func (r *SiteReconciler) wantUnits(a webstack.Account, sites map[string]site) ([]unit, error) {
	if a.Suspended {
		return nil, nil
	}
	var units []unit
	p := r.Paths
	if a.RedisMB > 0 {
		conf, err := p.RenderRedisConf(a)
		if err != nil {
			return nil, err
		}
		data, err := p.RenderRedisUnit(a, conf)
		if err != nil {
			return nil, err
		}
		units = append(units, unit{webstack.RedisUnit, p.RedisConfFile(a.UID), conf, data, path.Join(p.TenantRun(a.UID), "redis", "redis.sock")})
	}
	var versions []string
	for _, s := range sites {
		if s.tenant == a.ID && s.PHPVersion != "" && s.Served() && !slices.Contains(versions, s.PHPVersion) {
			versions = append(versions, s.PHPVersion)
		}
	}
	slices.Sort(versions)
	for _, v := range versions {
		if root := strings.ReplaceAll(p.PHPRoot, "{version}", v); !r.DryRun && !r.FS.Exists(root) {
			return nil, fmt.Errorf("PHP %s isn't installed on this server (no %s)", v, root)
		}
		conf, err := p.RenderPHPConf(a, v)
		if err != nil {
			return nil, err
		}
		data, err := p.RenderPHPUnit(a, v, conf)
		if err != nil {
			return nil, err
		}
		units = append(units, unit{webstack.PHPUnit(v), p.PHPConfFile(a.UID, v), conf, data, p.PHPSocket(a.UID, v)})
	}
	return units, nil
}

// prepareTenant sets up what a tenant's containers and the web servers need to reach its
// files: owner and group of the home, its SELinux level, and PHP's folders in it.
func (r *SiteReconciler) prepareTenant(ctx context.Context, uid uint32) error {
	home, user := r.Paths.Home(uid), fmt.Sprintf("t%d", uid)
	// The web servers (group up-web) may pass through to the sites, but not list the folder.
	if err := r.run(ctx, "install", "-d", "-m", "0710", "-o", fmt.Sprint(uid), "-g", "up-web", home); err != nil {
		return err
	}
	if err := r.run(ctx, "runuser", "-u", user, "--", "mkdir", "-p", "-m", "0700", "--", home+"/.php", home+"/.php/sessions", home+"/.php/tmp"); err != nil {
		return err
	}
	level, err := webstack.MCSLevel(uid)
	if err != nil {
		return err
	}
	// Once: the home's own label is set last. On a server without SELinux stat answers "?",
	// and there is nothing to set.
	out, err := r.output(ctx, "stat", "-c", "%C", "--", home)
	if err != nil {
		return err
	}
	if strings.HasSuffix(out, ":"+level) || strings.TrimSpace(out) == "?" {
		return nil
	}
	// As the tenant: a link planted in the home can't make root relabel anything else. Podman's
	// folder belongs to ids inside the tenant's containers, and Podman labels it itself.
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	_, err = r.Runner.Run(ctx, []string{"runuser", "-u", user, "--", "find", home, "-mindepth", "1", "-path", home + "/.local/share/containers", "-prune",
		"-o", "-exec", "chcon", "-h", "-l", level, "--", "{}", "+"})
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("SELinux level of the home: %w", ctx.Err())
	case err != nil && !errors.Is(err, ErrDryRun):
		// Files that belong to someone else, say. They stay as they are, readable for the
		// tenant's containers. Others' containers don't get past the home itself.
		r.Log.Warn("some files keep their SELinux level", "uid", uid, "err", err)
	}
	return r.run(ctx, "runuser", "-u", user, "--", "chcon", "-h", "-l", level, "--", home)
}

// startUnits writes and starts a tenant's containers. Ones that are no longer wanted keep
// running until dropUnits, so that no site loses its PHP before the web server has moved on.
// If PHP doesn't start, everything is put back. A Redis that doesn't start is only reported:
// sites work without it.
func (r *SiteReconciler) startUnits(ctx context.Context, uid uint32, want []unit) (redis error, err error) {
	if len(want) == 0 {
		return nil, nil
	}
	state, err := r.loadUnits()
	if err != nil {
		return nil, err
	}
	had := state[uid]
	// Recorded before anything starts: if a start fails halfway, a later suspension or removal
	// must still know what to stop.
	known := slices.Clone(had)
	for _, u := range want {
		if !slices.Contains(known, u.name) {
			known = append(known, u.name)
		}
	}
	if len(known) != len(had) {
		state[uid] = known
		if err := r.saveUnits(state); err != nil {
			return nil, err
		}
	}

	// root's, but readable by the tenant, whose Podman mounts what is in it.
	if err := r.run(ctx, "install", "-d", "-m", "2750", "-o", "root", "-g", fmt.Sprint(uid), r.Paths.TenantConf(uid)); err != nil {
		return nil, err
	}
	// systemd-tmpfiles also makes the socket folders after a restart of the server, and gives
	// them their SELinux label, without which the containers can't write there.
	tmpfiles, err := r.Paths.RenderTmpfiles(uid)
	if err != nil {
		return nil, err
	}
	if err := r.FS.WriteFile(r.Paths.TmpfilesFile(uid), tmpfiles, 0o644); err != nil {
		return nil, err
	}
	if err := r.run(ctx, "systemd-tmpfiles", "--create", r.Paths.TmpfilesFile(uid)); err != nil {
		return nil, err
	}

	c := &change{fs: r.FS}
	changed := map[string]bool{}
	undo := func(err error) error {
		ctx, cancel := undoContext(ctx)
		defer cancel()
		uerr := c.undo()
		if len(changed) > 0 {
			uerr = errors.Join(uerr, r.systemctl(ctx, uid, "daemon-reload"))
			for _, u := range want {
				if changed[u.name] && slices.Contains(had, u.name) {
					uerr = errors.Join(uerr, r.systemctl(ctx, uid, "restart", u.name+".service"))
				}
			}
		}
		if uerr != nil {
			r.Log.Error("putting the tenant's containers back", "uid", uid, "err", uerr)
		}
		return err
	}
	for _, u := range want {
		a, err := c.write(u.confFile, u.conf, 0o640)
		if err != nil {
			return nil, undo(err)
		}
		b, err := c.write(r.Paths.QuadletFile(uid, u.name), u.data, 0o644)
		if err != nil {
			return nil, undo(err)
		}
		if a || b {
			changed[u.name] = true
		}
	}
	if len(changed) > 0 {
		if err := r.systemctl(ctx, uid, "daemon-reload"); err != nil {
			return nil, undo(err)
		}
	}
	for _, u := range want {
		verb := "start" // no effect if it runs
		if changed[u.name] && slices.Contains(had, u.name) {
			verb = "restart"
		}
		err := r.systemctl(ctx, uid, verb, u.name+".service")
		if err == nil {
			err = r.waitFor(ctx, u.socket)
		}
		if err != nil && u.name == webstack.RedisUnit {
			redis = err
			continue
		}
		if err != nil {
			return redis, undo(fmt.Errorf("%s: %w", u.name, err))
		}
	}
	return redis, nil
}

// waitFor waits until a container has made its socket: systemd only knows that it started.
func (r *SiteReconciler) waitFor(ctx context.Context, socket string) error {
	if r.DryRun || r.StartWait == 0 {
		return nil
	}
	for end := time.Now().Add(r.StartWait); ; time.Sleep(100 * time.Millisecond) {
		if r.FS.Exists(socket) {
			return nil
		}
		if time.Now().After(end) || ctx.Err() != nil {
			return fmt.Errorf("it didn't open %s within %s", socket, r.StartWait)
		}
	}
}

// dropUnits stops and removes the tenant's containers that aren't wanted (any more).
func (r *SiteReconciler) dropUnits(ctx context.Context, uid uint32, want []unit) error {
	state, err := r.loadUnits()
	if err != nil {
		return err
	}
	var keep, gone []string
	for _, n := range state[uid] {
		if slices.ContainsFunc(want, func(u unit) bool { return u.name == n }) {
			keep = append(keep, n)
		} else {
			gone = append(gone, n)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	for _, n := range gone {
		// Stopped before its file goes: without the file systemd wouldn't know it any more.
		if err := r.systemctl(ctx, uid, "stop", n+".service"); err != nil {
			r.Log.Warn("stop a tenant's container", "uid", uid, "unit", n, "err", err)
		}
		files := []string{r.Paths.QuadletFile(uid, n)}
		if n == webstack.RedisUnit {
			files = append(files, r.Paths.RedisConfFile(uid))
		} else if tag, ok := strings.CutPrefix(n, "up-php-fpm-"); ok {
			files = append(files, r.Paths.PHPConfFile(uid, tag))
		} else if strings.HasPrefix(n, "lsphp") {
			files = append(files, fmt.Sprintf("/etc/tmpfiles.d/ultrapanel-php-%d.conf", uid))
		}
		for _, f := range files {
			if err := r.FS.RemoveAll(f); err != nil {
				return err
			}
		}
	}
	if err := r.systemctl(ctx, uid, "daemon-reload"); err != nil {
		// An expired tenant's service manager may be gone, and its containers with it.
		r.Log.Warn("reload a tenant's units", "uid", uid, "err", err)
	}
	if len(keep) == 0 {
		delete(state, uid)
		if err := r.FS.RemoveAll(r.Paths.TmpfilesFile(uid)); err != nil {
			return err
		}
	} else {
		state[uid] = keep
	}
	return r.saveUnits(state)
}
