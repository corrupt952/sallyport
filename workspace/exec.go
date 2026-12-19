package workspace

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func Exec(pwd string, args []string) (int, error) {
	if len(args) == 0 {
		return 1, errors.New("no command specified")
	}
	if c, err := canonical(pwd); err == nil {
		pwd = c
	}
	root := FindRoot(pwd)

	var cmd *exec.Cmd
	if root == "" {
		cmd = exec.Command(args[0], args[1:]...)
	} else {
		cfg, _, err := LoadTrustedConfig(ConfigPath(root))
		if err != nil {
			return 1, err
		}
		vars := WorkspaceVars(root, cfg)
		if cfg.Expand {
			shell, err := resolveExecShell()
			if err != nil {
				return 1, err
			}
			script := renderScript(nil, vars, "") + "exec \"$@\"\n"
			shellArgs := append([]string{"-c", script, "sallyport-exec"}, args...)
			cmd = exec.Command(shell, shellArgs...)
		} else {
			cmd = exec.Command(args[0], args[1:]...)
			cmd.Env = mergeEnv(os.Environ(), vars)
		}
	}

	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}

func resolveExecShell() (string, error) {
	if sh := os.Getenv("SHELL"); sh != "" {
		base := filepath.Base(sh)
		if base == "zsh" || base == "bash" {
			if path, err := exec.LookPath(sh); err == nil {
				return path, nil
			}
		}
	}
	for _, candidate := range []string{"bash", "zsh"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("cannot locate bash or zsh to expand workspace values")
}

func mergeEnv(base []string, vars []EnvVar) []string {
	overrides := make(map[string]string, len(vars))
	for _, v := range vars {
		overrides[v.Key] = v.Val
	}
	merged := make([]string, 0, len(base)+len(vars))
	for _, kv := range base {
		key, _, found := strings.Cut(kv, "=")
		if found {
			if _, replaced := overrides[key]; replaced {
				continue
			}
		}
		merged = append(merged, kv)
	}
	for _, v := range vars {
		merged = append(merged, v.Key+"="+v.Val)
	}
	return merged
}
