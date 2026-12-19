package workspace

import (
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
