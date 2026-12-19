package workspace

import (
	"errors"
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

	t.Run("symlinked workspace directory resolves to canonical path", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		base := t.TempDir()
		realDir := filepath.Join(base, "real")
		linkDir := filepath.Join(base, "link")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		writeConfig(t, realDir, `{"env": {"K": "1"}}`)
		if err := Trust(ConfigPath(realDir)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}

		wantRoot, err := canonical(realDir)
		if err != nil {
			t.Fatal(err)
		}
		st, err := Inspect(linkDir)
		if err != nil {
			t.Fatal(err)
		}
		if st.TrustState != "trusted" {
			t.Errorf("TrustState = %q, want trusted", st.TrustState)
		}
		if st.Root != wantRoot {
			t.Errorf("Root = %q, want %q", st.Root, wantRoot)
		}
		wantCfg := filepath.Join(wantRoot, ConfigFileName)
		if st.ConfigPath != wantCfg {
			t.Errorf("ConfigPath = %q, want %q", st.ConfigPath, wantCfg)
		}
	})

	t.Run("symlinked config preserves logical config identity", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		base := t.TempDir()
		targetDir := filepath.Join(base, "nix-store")
		wsDir := filepath.Join(base, "ws")
		for _, d := range []string{targetDir, wsDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		target := filepath.Join(targetDir, "config.jsonc")
		if err := os.WriteFile(target, []byte(`{"env": {"NIX_VAR": "1"}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, ConfigPath(wsDir)); err != nil {
			t.Fatal(err)
		}
		if err := Trust(ConfigPath(wsDir)); err != nil {
			t.Fatal(err)
		}

		wantID, err := configIdentity(ConfigPath(wsDir))
		if err != nil {
			t.Fatal(err)
		}
		st, err := Inspect(wsDir)
		if err != nil {
			t.Fatal(err)
		}
		if st.TrustState != "trusted" {
			t.Errorf("TrustState = %q, want trusted", st.TrustState)
		}
		if st.ConfigPath != wantID {
			t.Errorf("ConfigPath = %q, want %q", st.ConfigPath, wantID)
		}
		wantKeys := []string{"WORKSPACE_PATH", "NIX_VAR"}
		if !reflect.DeepEqual(st.EnvKeys, wantKeys) {
			t.Errorf("EnvKeys = %v, want %v", st.EnvKeys, wantKeys)
		}
	})

	t.Run("untrusted broken config reports untrusted with parse detail", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {`)

		st, err := Inspect(dir)
		if err != nil {
			t.Fatal(err)
		}
		if st.TrustState != "untrusted" {
			t.Errorf("TrustState = %q, want untrusted", st.TrustState)
		}
		if st.HasConfig {
			t.Error("HasConfig = true, want false")
		}
		if st.TrustDetail == "" {
			t.Error("expected non-empty TrustDetail for broken untrusted config")
		}
		if len(st.EnvKeys) != 0 {
			t.Errorf("EnvKeys = %v, want empty", st.EnvKeys)
		}
	})

	t.Run("forged grant for broken config reports invalid", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {`)

		cfgPath := ConfigPath(dir)
		id, err := configIdentity(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		fp, err := fingerprint(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		store, err := trustDir()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(store, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(store, fp), []byte(id+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		st, err := Inspect(dir)
		if err != nil {
			t.Fatal(err)
		}
		if st.TrustState != "invalid" {
			t.Errorf("TrustState = %q, want invalid", st.TrustState)
		}
		if st.HasConfig {
			t.Error("HasConfig = true, want false")
		}
		if st.TrustDetail == "" {
			t.Error("expected non-empty TrustDetail for invalid config")
		}
	})

	t.Run("custom WORKSPACE_PATH in env is not duplicated", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"WORKSPACE_PATH": "/custom", "Z_VAR": "1", "A_VAR": "2"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}

		st, err := Inspect(dir)
		if err != nil {
			t.Fatal(err)
		}
		if st.TrustState != "trusted" {
			t.Errorf("TrustState = %q, want trusted", st.TrustState)
		}
		wantKeys := []string{"A_VAR", "WORKSPACE_PATH", "Z_VAR"}
		if !reflect.DeepEqual(st.EnvKeys, wantKeys) {
			t.Errorf("EnvKeys = %v, want %v", st.EnvKeys, wantKeys)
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

	t.Run("skips stray subdirectories and empty grant files", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"K": "1"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		store, err := trustDir()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(store, "stray-dir"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(store, "empty-grant"), []byte("  \n\t "), 0o600); err != nil {
			t.Fatal(err)
		}

		grants, err := ListGrants()
		if err != nil {
			t.Fatal(err)
		}
		if len(grants) != 1 || grants[0].State != "trusted" {
			t.Fatalf("got %+v, want single trusted grant", grants)
		}
	})

	t.Run("returns error on unreadable grant record", func(t *testing.T) {
		skipIfRoot(t)
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"K": "1"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		store, err := trustDir()
		if err != nil {
			t.Fatal(err)
		}
		bad := filepath.Join(store, "unreadable-record")
		if err := os.WriteFile(bad, []byte("/some/path\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(bad, 0o600) })

		if _, err := ListGrants(); err == nil {
			t.Fatal("ListGrants succeeded with unreadable grant record")
		}
	})

	t.Run("reports unreadable when target config cannot be read", func(t *testing.T) {
		skipIfRoot(t)
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"K": "1"}}`)
		cfgPath := ConfigPath(dir)
		if err := Trust(cfgPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(cfgPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfgPath, 0o644) })

		grants, err := ListGrants()
		if err != nil {
			t.Fatal(err)
		}
		if len(grants) != 1 || grants[0].State != "unreadable" {
			t.Fatalf("got %+v, want single unreadable grant", grants)
		}
	})

	t.Run("reports dangling symlinked config as unreadable", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		base := t.TempDir()
		targetDir := filepath.Join(base, "store")
		wsDir := filepath.Join(base, "ws")
		for _, d := range []string{targetDir, wsDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		target := filepath.Join(targetDir, "config.jsonc")
		if err := os.WriteFile(target, []byte(`{"env": {"K": "1"}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, ConfigPath(wsDir)); err != nil {
			t.Fatal(err)
		}
		if err := Trust(ConfigPath(wsDir)); err != nil {
			t.Fatal(err)
		}

		grants, err := ListGrants()
		if err != nil {
			t.Fatal(err)
		}
		if len(grants) != 1 || grants[0].State != "trusted" {
			t.Fatalf("before remove: got %+v, want single trusted grant", grants)
		}

		if err := os.Remove(target); err != nil {
			t.Fatal(err)
		}
		grants, err = ListGrants()
		if err != nil {
			t.Fatal(err)
		}
		if len(grants) != 1 || grants[0].State != "unreadable" {
			t.Fatalf("after remove: got %+v, want single unreadable grant", grants)
		}
	})

	t.Run("sorts multiple grants for the same path deterministically", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"K": "1"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}
		writeConfig(t, dir, `{"env": {"K": "2"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}

		grants, err := ListGrants()
		if err != nil {
			t.Fatal(err)
		}
		if len(grants) != 2 {
			t.Fatalf("got %d grants (%+v), want 2", len(grants), grants)
		}
		if grants[0].Path != grants[1].Path {
			t.Errorf("paths differ: %q vs %q", grants[0].Path, grants[1].Path)
		}
		wantStates := []string{"modified", "trusted"}
		for i, want := range wantStates {
			if grants[i].State != want {
				t.Errorf("grants[%d] = %+v, want state %q", i, grants[i], want)
			}
		}
	})

	t.Run("surfaces store listing error", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		dir := t.TempDir()
		writeConfig(t, dir, `{"env": {"K": "1"}}`)
		if err := Trust(ConfigPath(dir)); err != nil {
			t.Fatal(err)
		}

		wantErr := errors.New("injected list failure")
		orig := listTrustStore
		listTrustStore = func(string) ([]os.DirEntry, error) {
			return nil, wantErr
		}
		t.Cleanup(func() { listTrustStore = orig })

		_, err := ListGrants()
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
	})
}
