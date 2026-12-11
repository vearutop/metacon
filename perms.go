package metacon

import (
	"log"
	"os"
	"path/filepath"
	"strings"
)

// warnPerms tells when other local users could open the service databases (users, tokens, jobs),
// which would let them add an account with a plain sqlite client. It changes nothing.
func (a *App) warnPerms() {
	meta, _, _ := strings.Cut(strings.TrimPrefix(a.cfg.expand(a.cfg.MetaDB.DSN, ""), "file:"), "?")

	for _, p := range []string{a.cfg.Root, filepath.Dir(meta), meta, filepath.Join(a.cfg.Root, "queue.sqlite")} {
		if st, err := os.Stat(p); err == nil && st.Mode().Perm()&0o077 != 0 {
			log.Printf("WARNING: %s has mode %04o, other users of this host may be able to read or change service data, run: chmod go-rwx %s", p, st.Mode().Perm(), p)
		}
	}
}
