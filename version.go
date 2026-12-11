package metacon

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
)

// Version describes this build as "key: value" lines, it is printed by the -version flag and checked before an update.
func Version() string {
	var b strings.Builder

	if bi, ok := debug.ReadBuildInfo(); ok {
		fmt.Fprintf(&b, "program: %s\nversion: %s\n", bi.Path, bi.Main.Version)

		for _, d := range bi.Deps {
			if d.Path == "github.com/vearutop/metacon" {
				v := d.Version
				if d.Replace != nil {
					v += " => " + d.Replace.Path
				}

				fmt.Fprintf(&b, "metacon: %s\n", v)
			}
		}

		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision", "vcs.time", "vcs.modified":
				k := strings.TrimPrefix(s.Key, "vcs.")
				if k == "time" {
					k = "commit time"
				}

				fmt.Fprintf(&b, "%s: %s\n", k, s.Value)
			}
		}
	}

	fmt.Fprintf(&b, "go: %s\nplatform: %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)

	return b.String()
}
