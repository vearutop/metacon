package metacon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const maxBinary = 1 << 30

// staged is a candidate binary that passed the -version check and waits for an admin to apply it.
type staged struct {
	Path, Sum, Info, From string
	Size                  int64
}

// updateInfo is the Update section of the admin page.
func (a *App) updateInfo() page {
	exe, _ := os.Executable()           //nolint:errcheck // Best effort, the result is optional here.
	exe, _ = filepath.EvalSymlinks(exe) //nolint:errcheck // Best effort, the result is optional here.

	n, _ := a.store.RunningJobs() //nolint:errcheck // Best effort, the result is optional here.

	a.upMu.Lock()
	defer a.upMu.Unlock()

	_, err := os.Stat(exe + ".prev")

	return page{"Version": Version(), "Exe": exe, "Prev": exe + ".prev", "HasPrev": err == nil, "Staged": a.staged, "Running": n}
}

// updateStage takes a binary from an upload or a local path, checks it with -version and keeps it for apply.
func (a *App) updateStage(w http.ResponseWriter, r *http.Request, u User) {
	dir := filepath.Join(a.cfg.Root, "update")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fail(w, err)

		return
	}

	src, from, err := updateSource(r)
	if err != nil {
		fail(w, err)

		return
	}

	defer src.Close() //nolint:errcheck

	dst := filepath.Join(dir, "staged-"+randToken()) // Unique, so a failed attempt never touches the file that waits for apply.

	sum, size, err := writeExec(dst, src)
	if err != nil {
		fail(w, err)

		return
	}

	if want := strings.ToLower(strings.TrimSpace(r.FormValue("sha256"))); want != "" && want != sum {
		_ = os.Remove(dst) //nolint:errcheck // Best effort cleanup.

		fail(w, fmt.Errorf("sha256 mismatch: got %s", sum))

		return
	}

	out, err := checkBinary(r.Context(), dst)
	if err != nil {
		_ = os.Remove(dst) //nolint:errcheck // Best effort cleanup.

		fail(w, err)

		return
	}

	a.replaceStaged(dir, &staged{Path: dst, Sum: sum, Info: out, From: from, Size: size})

	log.Printf("update: %s staged %s sha256 %s", u.Login, from, sum)
	http.Redirect(w, r, "/admin#update", http.StatusSeeOther)
}

// updateSource opens the binary from a local path or an uploaded file.
func updateSource(r *http.Request) (src io.ReadCloser, from string, err error) {
	p := strings.TrimSpace(r.FormValue("path"))
	if p == "" {
		f, h, err := r.FormFile("binary")
		if err != nil {
			return nil, "", errors.New("choose a file or enter a local path")
		}

		return f, "upload " + h.Filename, nil
	}

	f, err := os.Open(p) //nolint:gosec // Admins choose the binary to run, that is the purpose of the update.
	if err != nil {
		return nil, "", err
	}

	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close() //nolint:errcheck // Read-only file.

		return nil, "", errors.New("not a regular file: " + p)
	}

	return f, p, nil
}

// checkBinary runs the candidate with -version and checks its platform, it returns the version info.
func checkBinary(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, path, "-version").Output()
	if err != nil {
		return "", fmt.Errorf("the file does not run with -version: %w", err)
	}

	if want := "platform: " + runtime.GOOS + "/" + runtime.GOARCH; !strings.Contains(string(out), want+"\n") {
		return "", fmt.Errorf("wrong platform, need %q in:\n%s", want, out)
	}

	return string(out), nil
}

// replaceStaged makes s the staged binary and removes the previous one and leftovers of earlier runs.
func (a *App) replaceStaged(dir string, s *staged) {
	a.upMu.Lock()
	old := a.staged
	a.staged = s
	a.upMu.Unlock()

	if old != nil {
		_ = os.Remove(old.Path) //nolint:errcheck // Best effort cleanup.
	}

	stale, _ := filepath.Glob(filepath.Join(dir, "staged-*")) //nolint:errcheck // Only fails on a bad pattern.
	for _, p := range stale {
		if p != s.Path {
			_ = os.Remove(p) //nolint:errcheck // Best effort cleanup.
		}
	}
}

// updateApply swaps the running binary for the staged one and re-executes it, running jobs prevent it.
// The staged binary stays available if anything fails before the swap.
func (a *App) updateApply(w http.ResponseWriter, r *http.Request, u User) {
	a.upMu.Lock()
	defer a.upMu.Unlock() // Concurrent applies and stages wait, a second apply finds nothing staged.

	s := a.staged
	if s == nil || s.Sum != r.FormValue("sha256") {
		fail(w, errors.New("nothing staged or it has changed, check the binary again"))

		return
	}

	n, err := a.store.RunningJobs()
	if err != nil {
		fail(w, fmt.Errorf("count running jobs: %w", err))

		return
	}

	if n > 0 {
		fail(w, fmt.Errorf("%d jobs are running, wait for them to finish", n))

		return
	}

	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}

	if err == nil {
		err = verifyStaged(s)
	}

	if err == nil {
		err = swapBinary(exe, s.Path)
	}

	if err != nil {
		fail(w, err)

		return
	}

	a.staged = nil

	log.Printf("update: %s applied sha256 %s, restarting", u.Login, s.Sum)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, `<meta http-equiv="refresh" content="5;url=/admin"><p>Restarting, this page reloads in 5 seconds. Queued jobs continue after the restart.`) //nolint:errcheck // Best effort, the result is optional here.

	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	go a.reexec(r.Context(), exe)
}

// reexec stops the queue and replaces the process with exe, after the response is sent.
func (a *App) reexec(ctx context.Context, exe string) {
	time.Sleep(300 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)

	_ = a.broker.Close(ctx) //nolint:errcheck // Stops claiming jobs, a restart follows anyway.

	cancel()

	err := syscall.Exec(exe, os.Args, os.Environ()) //nolint:gosec // Re-executes the binary that was just swapped in by an admin.
	log.Fatal("update: re-exec failed, start metacon manually: ", err)
}

// verifyStaged checks that the staged file still has the hash that was shown to the admin.
func verifyStaged(s *staged) error {
	f, err := os.Open(s.Path)
	if err != nil {
		return err
	}

	defer f.Close() //nolint:errcheck

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}

	if hex.EncodeToString(h.Sum(nil)) != s.Sum {
		return errors.New("the staged file has changed, stage it again")
	}

	return nil
}

// writeExec saves src as an executable file and returns its sha256 and size.
func writeExec(path string, src io.Reader) (sum string, size int64, err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755) //nolint:gosec // The staged binary must be executable.
	if err != nil {
		return "", 0, err
	}

	h := sha256.New()

	size, err = io.Copy(io.MultiWriter(f, h), src)
	if err == nil {
		err = f.Sync()
	}

	if cerr := f.Close(); err == nil {
		err = cerr
	}

	if err != nil {
		_ = os.Remove(path) //nolint:errcheck // Best effort cleanup.

		return "", 0, err
	}

	return hex.EncodeToString(h.Sum(nil)), size, nil
}

// swapBinary renames exe to exe.prev and puts a copy of src in its place, the new file is staged
// next to exe to keep the rename atomic.
func swapBinary(exe, src string) error {
	in, err := os.Open(src) //nolint:gosec // Staged by an admin.
	if err != nil {
		return err
	}

	defer in.Close() //nolint:errcheck

	tmp := exe + ".new"
	if _, _, err := writeExec(tmp, in); err != nil {
		return err
	}

	prev := exe + ".prev"
	_ = os.Remove(prev) //nolint:errcheck // Best effort cleanup.

	if err := os.Rename(exe, prev); err != nil {
		_ = os.Remove(tmp) //nolint:errcheck // Best effort cleanup.

		return err
	}

	if err := os.Rename(tmp, exe); err != nil {
		_ = os.Rename(prev, exe) //nolint:errcheck // Best effort cleanup.

		return err
	}

	return nil
}
