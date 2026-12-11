package metacon

import (
	"os"
	"path/filepath"

	"github.com/vearutop/flatjsonl/flatjsonl"
	"gopkg.in/yaml.v3"
)

// Preset is a named reusable import recipe.
type Preset struct {
	Name        string           `yaml:"name"`
	Description string           `yaml:"description"`
	FilePattern string           `yaml:"file_pattern"` // Glob hint, e.g. clicks-*.jsonl.gz.
	TableName   string           `yaml:"table_name"`   // Default table name.
	Config      flatjsonl.Config `yaml:"config"`
}

// loadPresets reads *.yaml presets from a dir, later files override earlier by name.
func loadPresets(dir string, into map[string]Preset) error {
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml")) //nolint:errcheck // Unreadable listing is shown as empty.

	for _, fn := range files {
		b, err := os.ReadFile(fn) //nolint:gosec
		if err != nil {
			return err
		}

		var p Preset
		if err := yaml.Unmarshal(b, &p); err != nil {
			return err
		}

		if p.Name == "" {
			p.Name = filepath.Base(fn[:len(fn)-len(".yaml")])
		}

		into[p.Name] = p
	}

	return nil
}
