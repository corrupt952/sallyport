package workspace

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func Exec(pwd string, args []string) (int, error) {
	if len(args) == 0 {
		return 1, errors.New("no command specified")
	}
	if c, err := canonical(pwd); err == nil {
		pwd = c
	}
	root := FindRoot(pwd)
	baseEnv := stripInternalEnv(os.Environ())

	var cmd *exec.Cmd
	if root == "" {
		cmd = exec.Command(args[0], args[1:]...)
		cmd.Env = baseEnv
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
			script := renderScript(nil, vars, "") + "exec -- \"$@\"\n"
			shellArgs := append([]string{"-c", script, "sallyport-exec"}, args...)
			cmd = exec.Command(shell, shellArgs...)
			cmd.Env = baseEnv
		} else {
			bin, err := resolveCommandInEnv(args[0], vars)
			if err != nil {
				return 1, err
			}
			cmd = exec.Command(bin, args[1:]...)
			cmd.Args[0] = args[0]
			cmd.Env = mergeEnv(baseEnv, vars)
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
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return exitErr.ExitCode(), nil
	}
	return 1, err
}

func stripInternalEnv(base []string) []string {
	cleaned := make([]string, 0, len(base))
	for _, kv := range base {
		if key, _, found := strings.Cut(kv, "="); found && key == stateEnvKey {
			continue
		}
		cleaned = append(cleaned, kv)
	}
	return cleaned
}

func resolveCommandInEnv(name string, vars []EnvVar) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	for _, v := range vars {
		if v.Key == "PATH" {
			return lookPathIn(name, v.Val)
		}
	}
	return name, nil
}

func lookPathIn(file, pathEnv string) (string, error) {
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			dir = "."
		}
		candidate := filepath.Join(dir, file)
		fi, err := os.Stat(candidate)
		if err == nil && !fi.IsDir() && fi.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", &exec.Error{Name: file, Err: exec.ErrNotFound}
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
