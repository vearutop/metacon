package metacon

import (
	"context"
	"io/fs"
	"path/filepath"
	"time"
)

func dirSize(dir string) (n int64) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error { //nolint:errcheck // Unreadable entries are skipped.
		if err == nil && !d.IsDir() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}

		return nil
	})

	return n
}

func (a *App) refreshSize(c Case) {
	_ = a.store.SetCaseSize(c.ID, dirSize(c.Dir)) //nolint:errcheck // Best effort, the result is optional here.
}

// scanUsage refreshes cached sizes of all cases periodically.
func (a *App) scanUsage(ctx context.Context) {
	for {
		cases, _ := a.store.Cases(0) //nolint:errcheck // Best effort, the result is optional here.
		for _, c := range cases {
			a.refreshSize(c)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(a.cfg.Usage.ScanInterval):
		}
	}
}
