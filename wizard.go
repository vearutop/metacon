package metacon

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/vearutop/flatjsonl/flatjsonl"
	"gopkg.in/yaml.v3"
)

// sampleLines is how many lines the column wizard scans, a shorter file is read completely.
const sampleLines = 1000

// maxKeys limits the columns of one import.
const maxKeys = 5000

func (a *App) wizardPage(w http.ResponseWriter, r *http.Request, u User, c Case) {
	files := r.URL.Query()["file"]
	if len(files) == 0 {
		fail(w, errors.New("select at least one file"))

		return
	}

	path, err := a.caseFile(c, files[0])
	if err != nil {
		fail(w, err)

		return
	}

	insp, err := flatjsonl.Inspect(flatjsonl.Flags{MaxLinesKeys: sampleLines}, flatjsonl.Config{}, flatjsonl.Input{FileName: path})
	if err != nil {
		fail(w, err)

		return
	}

	if len(insp.Keys) == 0 {
		fail(w, errors.New("no JSON keys found in the file"))

		return
	}

	// Start from a preset: its included keys are preselected, everything if it has none.
	preselected := a.presetKeys(c, r.URL.Query().Get("preset"))

	a.render(w, r, "wizard.html", &u, page{
		"Case": c, "Files": files, "Table": r.URL.Query().Get("table"), "Preset": r.URL.Query().Get("preset"),
		"Rows": wizardRows(insp, preselected), "Lines": insp.Lines, "Partial": insp.Lines >= sampleLines,
	})
}

// presetKeys lists keys included by the named preset.
func (a *App) presetKeys(c Case, name string) map[string]bool {
	keys := map[string]bool{}

	if name == "" {
		return keys
	}

	for _, p := range a.presetsFor(c) {
		if p.Name == name {
			for _, k := range p.Config.IncludeKeys {
				keys[k] = true
			}
		}
	}

	return keys
}

type wizardRow struct {
	flatjsonl.KeyInfo
	Pct     int
	Checked bool
}

func wizardRows(insp flatjsonl.Inspection, preselected map[string]bool) []wizardRow {
	rows := make([]wizardRow, len(insp.Keys))
	for i, k := range insp.Keys {
		rows[i] = wizardRow{k, int(min(k.Count*100/max(insp.Lines, 1), 100)), len(preselected) == 0 || preselected[k.Key]}
	}

	return rows
}

func (a *App) wizardRun(w http.ResponseWriter, r *http.Request, u User, c Case) {
	keys := r.Form["key"]
	if len(keys) == 0 || len(keys) > maxKeys {
		fail(w, errors.New("select at least one column"))

		return
	}

	// Base config comes from the chosen preset, only the included keys are replaced.
	var cfg flatjsonl.Config

	for _, p := range a.presetsFor(c) {
		if p.Name == r.FormValue("preset") {
			cfg = p.Config
		}
	}

	cfg.IncludeKeys = keys

	table := strings.TrimSpace(r.FormValue("table"))

	if name := strings.TrimSpace(r.FormValue("save_preset")); name != "" {
		if err := a.saveCasePreset(c, Preset{Name: name, TableName: table, Config: cfg}); err != nil {
			fail(w, err)

			return
		}
	}

	cfgJSON, _ := json.Marshal(cfg) //nolint:errcheck,errchkjson // Plain values always encode.

	if _, err := a.importWith(r.Context(), u, c, table, r.FormValue("preset"), string(cfgJSON), r.Form["file"]); err != nil {
		fail(w, err)

		return
	}

	a.back(w, r, c)
}

func (a *App) saveCasePreset(c Case, p Preset) error {
	if !nameRe.MatchString(p.Name) {
		return errors.New("preset name must match " + nameRe.String())
	}

	b, err := yaml.Marshal(p)
	if err != nil {
		return err
	}

	return writeCaseFile(c, "presets", p.Name+".yaml", b)
}
