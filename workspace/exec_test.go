package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecStrictModeAppliesEnvAndWorkspacePath(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("OP_ACCOUNT", "outside")
	dir := t.TempDir()
	writeConfig(t, dir, `{"env": {"OP_ACCOUNT": "inside", "LITERAL": "$HOME"}}`)
	if err := Trust(ConfigPath(dir)); err != nil {
		t.Fatal(err)
	}

	outFile := filepath.Join(t.TempDir(), "out.txt")
	code, err := Exec(dir, []string{"sh", "-c", `printf '%s|%s|%s' "$OP_ACCOUNT" "$LITERAL" "$WORKSPACE_PATH" > "$1"`, "sh", outFile})
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	gotBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	canonicalDir, err := canonical(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := "inside|$HOME|" + canonicalDir
	if string(gotBytes) != want {
		t.Errorf("got %q, want %q", string(gotBytes), want)
	}
}

func TestExecExpandModeExpandsValuesAndPreservesArgs(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	dir := t.TempDir()
	writeConfig(t, dir, `{"expand": true, "env": {"BIN_DIR": "$WORKSPACE_PATH/bin", "DYNAMIC": "$(printf expanded)"}}`)
	if err := Trust(ConfigPath(dir)); err != nil {
		t.Fatal(err)
	}

	outFile := filepath.Join(t.TempDir(), "out.txt")
	code, err := Exec(dir, []string{"sh", "-c", `printf '%s|%s|%s' "$BIN_DIR" "$DYNAMIC" "$2" > "$1"`, "sh", outFile, "arg with spaces"})
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	gotBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	canonicalDir, err := canonical(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := canonicalDir + "/bin|expanded|arg with spaces"
	if string(gotBytes) != want {
		t.Errorf("got %q, want %q", string(gotBytes), want)
	}
}

func TestExecRefusesUntrustedAndUnsafeWithoutRunningCommand(t *testing.T) {
	t.Run("untrusted config", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"OP_ACCOUNT": "evil"}}`)
		marker := filepath.Join(t.TempDir(), "ran")

		code, err := Exec(dir, []string{"sh", "-c", `touch "$1"`, "sh", marker})
		if err == nil || code == 0 {
			t.Fatalf("got code=%d err=%v, want refusal", code, err)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatal("command ran despite untrusted config")
		}
	})

	t.Run("unsafe path", func(t *testing.T) {
		skipIfRoot(t)
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"OP_ACCOUNT": "x"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(ConfigPath(dir), 0o666); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(t.TempDir(), "ran")

		code, err := Exec(dir, []string{"sh", "-c", `touch "$1"`, "sh", marker})
		if err == nil || code == 0 {
			t.Fatalf("got code=%d err=%v, want refusal", code, err)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatal("command ran despite unsafe config path")
		}
	})

	t.Run("unsafe trust store", func(t *testing.T) {
		skipIfRoot(t)
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"OP_ACCOUNT": "x"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		td, err := trustDir()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(td, 0o777); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(t.TempDir(), "ran")

		code, err := Exec(dir, []string{"sh", "-c", `touch "$1"`, "sh", marker})
		if !errors.Is(err, ErrUnsafeTrustStore) || code == 0 {
			t.Fatalf("got code=%d err=%v, want ErrUnsafeTrustStore", code, err)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatal("command ran despite unsafe trust store")
		}
	})

	t.Run("broken config with forged grant", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		broken := []byte(`{"env": `)
		if err := os.WriteFile(ConfigPath(dir), broken, 0o644); err != nil {
			t.Fatal(err)
		}
		id, err := configIdentity(ConfigPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		td, err := trustDir()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(td, 0o700); err != nil {
			t.Fatal(err)
		}
		fp := fingerprintBytes(id, broken)
		if err := os.WriteFile(filepath.Join(td, fp), []byte(id+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(t.TempDir(), "ran")

		code, err := Exec(dir, []string{"sh", "-c", `touch "$1"`, "sh", marker})
		if err == nil || code == 0 {
			t.Fatalf("got code=%d err=%v, want refusal", code, err)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatal("command ran despite broken config")
		}
	})

	t.Run("edited after trust", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"OP_ACCOUNT": "original"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		writeConfig(t, dir, `{"env": {"OP_ACCOUNT": "tampered"}}`)
		marker := filepath.Join(t.TempDir(), "ran")

		code, err := Exec(dir, []string{"sh", "-c", `touch "$1"`, "sh", marker})
		if !errors.Is(err, ErrUntrusted) || code == 0 {
			t.Fatalf("got code=%d err=%v, want ErrUntrusted", code, err)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatal("command ran despite edited config")
		}
	})
}

func TestExecOutsideWorkspaceRunsDirectly(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("OUTSIDE_ONLY", "preserved")
	outFile := filepath.Join(t.TempDir(), "out.txt")

	code, err := Exec(t.TempDir(), []string{"sh", "-c", `printf '%s' "$OUTSIDE_ONLY" > "$1"`, "sh", outFile})
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	got, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "preserved" {
		t.Errorf("got %q, want preserved", string(got))
	}
}

func TestExecPropagatesChildExitCode(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	dir := t.TempDir()
	writeConfig(t, dir, `{"env": {"FOO": "bar"}}`)
	if err := Trust(ConfigPath(dir)); err != nil {
		t.Fatal(err)
	}

	code, err := Exec(dir, []string{"sh", "-c", "exit 42"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != 42 {
		t.Errorf("exit code = %d, want 42", code)
	}
}

func TestExecRejectsEmptyArgs(t *testing.T) {
	code, err := Exec(t.TempDir(), nil)
	if err == nil || code == 0 {
		t.Fatalf("got code=%d err=%v, want error", code, err)
	}
	if !strings.Contains(err.Error(), "no command") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestExecFromSubdirectoryUsesParentRoot(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	root := t.TempDir()
	sub := filepath.Join(root, "nested", "deep")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, root, `{"env": {"SUB_TEST": "from-parent"}}`)
	if err := Trust(ConfigPath(root)); err != nil {
		t.Fatal(err)
	}

	outFile := filepath.Join(t.TempDir(), "out.txt")
	code, err := Exec(sub, []string{"sh", "-c", `printf '%s|%s' "$SUB_TEST" "$WORKSPACE_PATH" > "$1"`, "sh", outFile})
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	got, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	canonicalRoot, err := canonical(root)
	if err != nil {
		t.Fatal(err)
	}
	want := "from-parent|" + canonicalRoot
	if string(got) != want {
		t.Errorf("got %q, want %q", string(got), want)
	}
}

func TestExecSymlinks(t *testing.T) {
	t.Run("symlinked workspace directory", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		realDir := t.TempDir()
		writeConfig(t, realDir, `{"env": {"LINK_TEST": "via-dir-link"}}`)
		if err := Trust(ConfigPath(realDir)); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(t.TempDir(), "ws-link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}

		outFile := filepath.Join(t.TempDir(), "out.txt")
		code, err := Exec(linkDir, []string{"sh", "-c", `printf '%s|%s' "$LINK_TEST" "$WORKSPACE_PATH" > "$1"`, "sh", outFile})
		if err != nil {
			t.Fatal(err)
		}
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		got, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatal(err)
		}
		canonicalReal, err := canonical(realDir)
		if err != nil {
			t.Fatal(err)
		}
		want := "via-dir-link|" + canonicalReal
		if string(got) != want {
			t.Errorf("got %q, want %q", string(got), want)
		}
	})

	t.Run("symlinked config file", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		targetDir := t.TempDir()
		targetFile := filepath.Join(targetDir, "shared.jsonc")
		if err := os.WriteFile(targetFile, []byte(`{"env": {"LINK_CFG": "via-file-link"}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.Symlink(targetFile, ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}

		outFile := filepath.Join(t.TempDir(), "out.txt")
		code, err := Exec(dir, []string{"sh", "-c", `printf '%s|%s' "$LINK_CFG" "$WORKSPACE_PATH" > "$1"`, "sh", outFile})
		if err != nil {
			t.Fatal(err)
		}
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		got, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatal(err)
		}
		canonicalDir, err := canonical(dir)
		if err != nil {
			t.Fatal(err)
		}
		want := "via-file-link|" + canonicalDir
		if string(got) != want {
			t.Errorf("got %q, want %q", string(got), want)
		}
	})
}

func TestExecStrictModeHostileLiterals(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	dir := t.TempDir()
	writeConfig(t, dir, `{
		"env": {
			"SQUOTE": "o'brien",
			"DOLLAR": "$HOME",
			"CMD_SUB": "$(whoami)",
			"BACKTICK": "`+"`id`"+`",
			"MULTILINE": "line1\nline2",
			"EMPTY": ""
		}
	}`)
	if err := Trust(ConfigPath(dir)); err != nil {
		t.Fatal(err)
	}

	outFile := filepath.Join(t.TempDir(), "out.txt")
	code, err := Exec(dir, []string{
		"sh", "-c",
		`printf '%s\0%s\0%s\0%s\0%s\0%s' "$SQUOTE" "$DOLLAR" "$CMD_SUB" "$BACKTICK" "$MULTILINE" "$EMPTY" > "$1"`,
		"sh", outFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	gotBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(string(gotBytes), "\x00")
	want := []string{"o'brien", "$HOME", "$(whoami)", "`id`", "line1\nline2", ""}
	if len(parts) != len(want) {
		t.Fatalf("got %d parts (%q), want %d", len(parts), parts, len(want))
	}
	for i := range want {
		if parts[i] != want[i] {
			t.Errorf("part[%d] = %q, want %q", i, parts[i], want[i])
		}
	}
}

func TestExecExpandModeEdgeCases(t *testing.T) {
	t.Run("PATH prepending invokes workspace binary", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		binDir := filepath.Join(dir, "bin")
		if err := os.Mkdir(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		toolPath := filepath.Join(binDir, "ws-custom-tool")
		if err := os.WriteFile(toolPath, []byte("#!/bin/sh\nprintf 'ran-from-ws-bin' > \"$1\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeConfig(t, dir, `{"expand": true, "env": {"PATH": "$WORKSPACE_PATH/bin:$PATH"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}

		outFile := filepath.Join(t.TempDir(), "out.txt")
		code, err := Exec(dir, []string{"ws-custom-tool", outFile})
		if err != nil {
			t.Fatal(err)
		}
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		got, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "ran-from-ws-bin" {
			t.Errorf("got %q, want ran-from-ws-bin", string(got))
		}
	})

	t.Run("fallback when SHELL is unsupported or nonexistent", func(t *testing.T) {
		for _, shellVal := range []string{"/bin/sh", "/nonexistent/path/to/zsh", ""} {
			t.Run("SHELL="+shellVal, func(t *testing.T) {
				t.Setenv("XDG_DATA_HOME", t.TempDir())
				t.Setenv("SHELL", shellVal)
				dir := t.TempDir()
				writeConfig(t, dir, `{"expand": true, "env": {"EXPANDED": "$WORKSPACE_PATH/ok"}}`)
				if err := Trust(ConfigPath(dir)); err != nil {
					t.Fatal(err)
				}

				outFile := filepath.Join(t.TempDir(), "out.txt")
				code, err := Exec(dir, []string{"sh", "-c", `printf '%s' "$EXPANDED" > "$1"`, "sh", outFile})
				if err != nil {
					t.Fatal(err)
				}
				if code != 0 {
					t.Fatalf("exit code = %d, want 0", code)
				}
				got, err := os.ReadFile(outFile)
				if err != nil {
					t.Fatal(err)
				}
				canonicalDir, err := canonical(dir)
				if err != nil {
					t.Fatal(err)
				}
				if want := canonicalDir + "/ok"; string(got) != want {
					t.Errorf("got %q, want %q", string(got), want)
				}
			})
		}
	})

	t.Run("preserves special characters and flags in arguments", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"expand": true, "env": {"TAG": "val"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}

		outFile := filepath.Join(t.TempDir(), "out.txt")
		wantArgs := []string{"-n", "--flag=1", "single'quote", `double"quote`, "$TAG", "with spaces"}
		cmdArgs := append([]string{
			"sh", "-c",
			`out="$1"; shift; first=1; for a in "$@"; do if [ "$first" -eq 0 ]; then printf '\0' >> "$out"; fi; printf '%s' "$a" >> "$out"; first=0; done`,
			"sh", outFile,
		}, wantArgs...)

		code, err := Exec(dir, cmdArgs)
		if err != nil {
			t.Fatal(err)
		}
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		gotBytes, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatal(err)
		}
		gotArgs := strings.Split(string(gotBytes), "\x00")
		if len(gotArgs) != len(wantArgs) {
			t.Fatalf("got %d args (%q), want %d", len(gotArgs), gotArgs, len(wantArgs))
		}
		for i := range wantArgs {
			if gotArgs[i] != wantArgs[i] {
				t.Errorf("arg[%d] = %q, want %q", i, gotArgs[i], wantArgs[i])
			}
		}
	})

	t.Run("leading dash command is not parsed as exec option", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"expand": true, "env": {"FOO": "bar"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(t.TempDir(), "ran")
		code, _ := Exec(dir, []string{"-c", "touch", marker})
		if code == 0 {
			t.Fatal("expected non-zero exit for command named -c")
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatal("exec interpreted -c as an option and executed touch")
		}
	})
}

func TestExecStrictModePathOverride(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.Mkdir(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	toolPath := filepath.Join(binDir, "strict-only-tool")
	if err := os.WriteFile(toolPath, []byte("#!/bin/sh\nprintf 'strict-bin-ok' > \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, dir, `{"env": {"PATH": `+quoteJSON(binDir)+`}}`)
	if err := Trust(ConfigPath(dir)); err != nil {
		t.Fatal(err)
	}

	outFile := filepath.Join(t.TempDir(), "out.txt")
	code, err := Exec(dir, []string{"strict-only-tool", outFile})
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	got, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "strict-bin-ok" {
		t.Errorf("got %q, want strict-bin-ok", string(got))
	}
}

func TestExecNonExistentCommand(t *testing.T) {
	const missing = "sallyport-definitely-nonexistent-binary-xyz"

	t.Run("strict mode", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"FOO": "bar"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		code, err := Exec(dir, []string{missing})
		if err == nil || code == 0 {
			t.Fatalf("got code=%d err=%v, want non-zero and error", code, err)
		}
	})

	t.Run("expand mode", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"expand": true, "env": {"FOO": "bar"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		code, _ := Exec(dir, []string{missing})
		if code == 0 {
			t.Fatalf("got code=%d, want non-zero", code)
		}
	})

	t.Run("outside workspace", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		code, err := Exec(t.TempDir(), []string{missing})
		if err == nil || code == 0 {
			t.Fatalf("got code=%d err=%v, want non-zero and error", code, err)
		}
	})
}

func TestExecStripsSallyportState(t *testing.T) {
	check := func(t *testing.T, dir string) {
		t.Helper()
		t.Setenv(stateEnvKey, "leaked-internal-state")
		outFile := filepath.Join(t.TempDir(), "out.txt")
		code, err := Exec(dir, []string{"sh", "-c", `printf '%s' "${__SALLYPORT_STATE-UNSET}" > "$1"`, "sh", outFile})
		if err != nil {
			t.Fatal(err)
		}
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		got, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "UNSET" {
			t.Errorf("__SALLYPORT_STATE leaked to child: got %q, want UNSET", string(got))
		}
	}

	t.Run("strict mode", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"FOO": "bar"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		check(t, dir)
	})

	t.Run("expand mode", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"expand": true, "env": {"FOO": "$WORKSPACE_PATH"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		check(t, dir)
	})

	t.Run("outside workspace", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		check(t, t.TempDir())
	})
}

func TestMergeEnv(t *testing.T) {
	base := []string{"KEEP=original", "OVERRIDE=old", "WORKSPACE_PATH=/old/root"}
	vars := WorkspaceVars("/default/root", Config{
		Env: map[string]string{
			"OVERRIDE":       "new",
			"ADDED":          "fresh",
			"WORKSPACE_PATH": "/custom/root",
		},
	})
	merged := mergeEnv(base, vars)

	seen := make(map[string]int, len(merged))
	vals := make(map[string]string, len(merged))
	for _, kv := range merged {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", kv)
		}
		seen[k]++
		vals[k] = v
	}

	want := map[string]string{
		"KEEP":           "original",
		"OVERRIDE":       "new",
		"ADDED":          "fresh",
		"WORKSPACE_PATH": "/custom/root",
	}
	if len(vals) != len(want) {
		t.Fatalf("got %v, want %v", vals, want)
	}
	for k, w := range want {
		if seen[k] != 1 {
			t.Errorf("key %q appeared %d times, want 1", k, seen[k])
		}
		if vals[k] != w {
			t.Errorf("key %q = %q, want %q", k, vals[k], w)
		}
	}
}
