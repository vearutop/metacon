package metacon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func (c Config) homeEnabled() bool { return len(c.homeRootList) > 0 }

// homeRoots lists allowed roots as configured and with symlinks resolved.
func (c Config) homeRoots() (res []string) {
	for _, r := range c.homeRootList {
		r = filepath.Clean(r)
		res = append(res, r)

		if e, err := filepath.EvalSymlinks(r); err == nil && e != r {
			res = append(res, e)
		}
	}

	return res
}

func (c Config) insideHomeRoot(dir string) bool {
	for _, r := range c.homeRoots() {
		if strictlyInside(r, dir) {
			return true
		}
	}

	return false
}

// checkHome validates a home dir a user has chosen at sign-up and returns its resolved path: it must be inside
// the allowed roots, writable by metacon and not overlap with homes of others.
func (a *App) checkHome(home string) (string, error) {
	if !filepath.IsAbs(home) || slices.Contains(strings.Split(filepath.ToSlash(home), "/"), "..") {
		return "", errors.New("home must be an absolute path with no .. elements")
	}

	home = filepath.Clean(home)
	if !a.cfg.insideHomeRoot(home) {
		return "", fmt.Errorf("home must be inside %s", strings.Join(a.cfg.homeRootList, " or "))
	}

	others, err := a.store.UserHomes()
	if err != nil {
		return "", err
	}

	others = append(others, a.cfg.Root)

	// Nothing is created before the home is known to be fine, a rejected sign-up leaves no dirs behind.
	if overlapsAny(others, home) || overlapsAny(others, resolveExisting(home)) {
		return "", errOverlap
	}

	res, err := a.createHome(home)
	if err != nil {
		return "", err
	}

	if overlapsAny(others, res) { // Symlinks may lead to another home.
		return "", errOverlap
	}

	return res, nil
}

var errOverlap = errors.New("home overlaps with another user's home or the metacon root")

func overlapsAny(others []string, p string) bool {
	return slices.ContainsFunc(others, func(o string) bool { return o == p || strictlyInside(o, p) || strictlyInside(p, o) })
}

// createHome creates the home dir, checks that it is inside allowed roots and writable, returns the resolved path.
func (a *App) createHome(home string) (string, error) {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "", fmt.Errorf("cannot create %s, create it and allow the metacon user to write there: %w", home, err)
	}

	res, err := filepath.EvalSymlinks(home)
	if err != nil || !a.cfg.insideHomeRoot(res) { // A symlink must not lead out of the roots.
		return "", errors.New("home resolves outside of the allowed roots")
	}

	f, err := os.CreateTemp(res, ".metacon-probe-*")
	if err != nil {
		return "", fmt.Errorf("metacon cannot write to %s, allow the metacon user to write there: %w", home, err)
	}

	_ = f.Close()           //nolint:errcheck // Probe file is disposable.
	_ = os.Remove(f.Name()) //nolint:errcheck // Probe file is disposable.

	return res, nil
}

// resolveExisting resolves symlinks of the longest existing part of p, the rest is kept as is.
func resolveExisting(p string) string {
	rest := ""

	for cur := p; ; cur = filepath.Dir(cur) {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest)
		}

		if filepath.Dir(cur) == cur {
			return p
		}

		rest = filepath.Join(filepath.Base(cur), rest)
	}
}
