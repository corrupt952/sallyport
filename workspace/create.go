package workspace

import (
	"fmt"
	"os"
	"path/filepath"
)

const configTemplate = `{
  // Environment variables applied while inside this workspace.
  // WORKSPACE_PATH is exported automatically.
  // Set "expand": true to let the active shell expand $VAR etc. in values.
  "env": {
  },
}
`

func Create(dir string) error {
	path := filepath.Join(dir, ConfigFileName)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("already exists: %s", path)
	}
	if err := os.WriteFile(path, []byte(configTemplate), 0o644); err != nil {
		return err
	}
	Ok("created %s", path)
	return Trust(path)
}
