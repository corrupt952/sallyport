package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type WorkspaceStatus struct {
	Root        string
	ConfigPath  string
	TrustState  string
	TrustDetail string
	HasConfig   bool
	Expand      bool
	EnvKeys     []string
}

type GrantEntry struct {
	Path  string
	State string
}

func Inspect(pwd string) (WorkspaceStatus, error) {
	if c, err := canonical(pwd); err == nil {
		pwd = c
	}
	root := FindRoot(pwd)
	if root == "" {
		return WorkspaceStatus{}, nil
	}
	cfgPath := ConfigPath(root)
	id, err := configIdentity(cfgPath)
	if err != nil {
		return WorkspaceStatus{}, err
	}
	st := WorkspaceStatus{
		Root:       root,
		ConfigPath: id,
	}

	cfg, _, err := LoadTrustedConfig(cfgPath)
	switch {
	case err == nil:
		st.TrustState = "trusted"
		st.HasConfig = true
		st.Expand = cfg.Expand
		st.EnvKeys = envKeyNames(root, cfg)
	case errors.Is(err, ErrUntrusted):
		st.TrustState = "untrusted"
		if parsed, parseErr := LoadConfig(cfgPath); parseErr == nil {
			st.HasConfig = true
			st.Expand = parsed.Expand
			st.EnvKeys = envKeyNames(root, parsed)
		} else {
			st.TrustDetail = parseErr.Error()
		}
	case errors.Is(err, ErrUnsafeTrustStore):
		st.TrustState = "unsafe_trust_store"
		st.TrustDetail = err.Error()
	case errors.Is(err, ErrUnsafePath):
		st.TrustState = "unsafe_path"
		st.TrustDetail = err.Error()
	default:
		st.TrustState = "invalid"
		st.TrustDetail = err.Error()
	}
	return st, nil
}

func envKeyNames(root string, cfg Config) []string {
	vars := WorkspaceVars(root, cfg)
	keys := make([]string, 0, len(vars))
	for _, v := range vars {
		keys = append(keys, v.Key)
	}
	return keys
}

func ListGrants() ([]GrantEntry, error) {
	dir, err := verifyTrustStore()
	if err != nil {
		return nil, err
	}
	entries, err := listTrustStore(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var grants []GrantEntry
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") || e.IsDir() {
			continue
		}
		record := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(record)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		path := strings.TrimSpace(string(data))
		if path == "" {
			continue
		}
		grants = append(grants, GrantEntry{
			Path:  path,
			State: grantState(path, e.Name()),
		})
	}
	sort.Slice(grants, func(i, j int) bool {
		if grants[i].Path != grants[j].Path {
			return grants[i].Path < grants[j].Path
		}
		return grants[i].State < grants[j].State
	})
	return grants, nil
}

func grantState(path, expectedFP string) string {
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return "missing"
		}
		return "unreadable"
	}
	fp, err := fingerprint(path)
	if err != nil {
		return "unreadable"
	}
	if fp == expectedFP {
		return "trusted"
	}
	return "modified"
}
