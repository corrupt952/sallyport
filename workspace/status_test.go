package workspace

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestInspectOutsideWorkspace(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	st, err := Inspect(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if st.Root != "" || st.ConfigPath != "" || st.HasConfig {
		t.Errorf("got %+v, want empty status", st)
	}
}

func TestInspectStates(t *testing.T) {
	t.Run("untrusted config still surfaces keys and expand", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"expand": true, "env": {"B_VAR": "secret", "A_VAR": "1"}}`)

		st, err := Inspect(dir)
		if err != nil {
			t.Fatal(err)
		}
		if st.TrustState != "untrusted" {
			t.Errorf("TrustState = %q, want untrusted", st.TrustState)
		}
		if !st.HasConfig || !st.Expand {
			t.Errorf("got HasConfig=%v Expand=%v, want true/true", st.HasConfig, st.Expand)
		}
		wantKeys := []string{"WORKSPACE_PATH", "A_VAR", "B_VAR"}
		if !reflect.DeepEqual(st.EnvKeys, wantKeys) {
			t.Errorf("EnvKeys = %v, want %v", st.EnvKeys, wantKeys)
		}
	})

	t.Run("trusted config reports trusted state from subdirectory", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		sub := filepath.Join(dir, "a", "b")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		writeConfig(t, dir, `{"env": {"OP_ACCOUNT": "acct.example.com"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}

		st, err := Inspect(sub)
		if err != nil {
			t.Fatal(err)
		}
		if st.TrustState != "trusted" {
			t.Errorf("TrustState = %q, want trusted", st.TrustState)
		}
		if st.Expand {
			t.Error("Expand = true, want false")
		}
		wantKeys := []string{"WORKSPACE_PATH", "OP_ACCOUNT"}
		if !reflect.DeepEqual(st.EnvKeys, wantKeys) {
			t.Errorf("EnvKeys = %v, want %v", st.EnvKeys, wantKeys)
		}
	})

	t.Run("unsafe path reports unsafe_path", func(t *testing.T) {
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

		st, err := Inspect(dir)
		if err != nil {
			t.Fatal(err)
		}
		if st.TrustState != "unsafe_path" {
			t.Errorf("TrustState = %q, want unsafe_path", st.TrustState)
		}
		if st.TrustDetail == "" {
			t.Error("expected non-empty TrustDetail for unsafe_path")
		}
	})

	t.Run("unsafe trust store reports unsafe_trust_store", func(t *testing.T) {
		skipIfRoot(t)
		xdg := t.TempDir()
		t.Setenv("XDG_DATA_HOME", xdg)
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"OP_ACCOUNT": "x"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		store, err := trustDir()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(store, 0o777); err != nil {
			t.Fatal(err)
		}

		st, err := Inspect(dir)
		if err != nil {
			t.Fatal(err)
		}
		if st.TrustState != "unsafe_trust_store" {
			t.Errorf("TrustState = %q, want unsafe_trust_store", st.TrustState)
		}
	})
}

func TestListGrants(t *testing.T) {
	t.Run("empty when trust store does not exist", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		grants, err := ListGrants()
		if err != nil {
			t.Fatal(err)
		}
		if len(grants) != 0 {
			t.Errorf("got %v, want empty", grants)
		}
	})

	t.Run("reports trusted, modified, and missing in sorted order", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		base := t.TempDir()
		dirA := filepath.Join(base, "a")
		dirB := filepath.Join(base, "b")
		dirC := filepath.Join(base, "c")
		for _, d := range []string{dirA, dirB, dirC} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			writeConfig(t, d, `{"env": {"K": "1"}}`)
			if err := Trust(ConfigPath(d)); err != nil {
				t.Fatal(err)
			}
		}

		writeConfig(t, dirB, `{"env": {"K": "2"}}`)
		if err := os.Remove(ConfigPath(dirC)); err != nil {
			t.Fatal(err)
		}

		store, err := trustDir()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(store, "leftover.tmp"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		grants, err := ListGrants()
		if err != nil {
			t.Fatal(err)
		}
		if len(grants) != 3 {
			t.Fatalf("got %d grants (%+v), want 3", len(grants), grants)
		}
		wantStates := []string{"trusted", "modified", "missing"}
		for i, want := range wantStates {
			if grants[i].State != want {
				t.Errorf("grants[%d] = %+v, want state %q", i, grants[i], want)
			}
		}
	})

	t.Run("rejects unsafe trust store", func(t *testing.T) {
		skipIfRoot(t)
		xdg := t.TempDir()
		t.Setenv("XDG_DATA_HOME", xdg)
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		store, err := trustDir()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(store, 0o777); err != nil {
			t.Fatal(err)
		}

		if _, err := ListGrants(); err == nil {
			t.Fatal("ListGrants succeeded on world-writable trust store")
		}
	})
}
