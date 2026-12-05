package policy

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/jobnestor/aigcp/internal/database"
	"gopkg.in/yaml.v3"
)

// Loader manages loading policies from files and database.
type Loader struct {
	mu          sync.RWMutex
	policies    []Policy
	policiesDir string
	pack        string // named pack in <policiesDir>/packs/
	store       database.Store
}

// loadPack loads a named policy pack from <policiesDir>/packs/<pack>.yaml.
func (l *Loader) loadPack(pack string) ([]Policy, error) {
	path := filepath.Join(l.policiesDir, "packs", pack+".yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading pack %s: %w", pack, err)
	}
	var list []Policy
	if err := yaml.Unmarshal(data, &list); err != nil {
		var single Policy
		if err2 := yaml.Unmarshal(data, &single); err2 != nil {
			return nil, fmt.Errorf("parsing pack %s: %w", pack, err)
		}
		list = []Policy{single}
	}
	for i := range list {
		if list[i].ID == "" {
			list[i].ID = fmt.Sprintf("%s#%d", pack, i)
		}
	}
	return list, nil
}

// ListPacks returns available pack names in <policiesDir>/packs/.
func (l *Loader) ListPacks() ([]string, error) {
	dir := filepath.Join(l.policiesDir, "packs")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var packs []string
	for _, e := range entries {
		if !e.IsDir() && (strings.HasSuffix(e.Name(), ".yaml") || strings.HasSuffix(e.Name(), ".yml")) {
			packs = append(packs, strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".yaml"), ".yml"))
		}
	}
	return packs, nil
}

// NewLoader creates a policy loader.
func NewLoader(policiesDir string, store database.Store) *Loader {
	return &Loader{
		policiesDir: policiesDir,
		store:       store,
	}
}

// NewLoaderWithPack creates a Loader that loads a named pack from
// <policiesDir>/packs/<pack>.yaml instead of loose files.
func NewLoaderWithPack(policiesDir, pack string, store database.Store) *Loader {
	return &Loader{
		policiesDir: policiesDir,
		pack:        pack,
		store:       store,
	}
}

// Load reads policies from the YAML directory and database, merges them.
func (l *Loader) Load() error {
	var all []Policy

	// Load from files (pack or directory).
	var filePolicies []Policy
	var err error
	if l.pack != "" {
		filePolicies, err = l.loadPack(l.pack)
	} else {
		filePolicies, err = l.loadFromDir()
	}
	if err != nil {
		slog.Warn("error loading file policies", "error", err)
	} else {
		all = append(all, filePolicies...)
	}

	// Load from database.
	dbPolicies, err := l.loadFromDB()
	if err != nil {
		slog.Warn("error loading db policies", "error", err)
	} else {
		all = append(all, dbPolicies...)
	}

	// Sort by priority (lower = higher priority).
	sort.Slice(all, func(i, j int) bool {
		return all[i].Priority < all[j].Priority
	})

	l.mu.Lock()
	l.policies = all
	l.mu.Unlock()

	slog.Info("policies loaded", "count", len(all))
	return nil
}

// GetPolicies returns a snapshot of all loaded policies.
func (l *Loader) GetPolicies() []Policy {
	l.mu.RLock()
	defer l.mu.RUnlock()
	result := make([]Policy, len(l.policies))
	copy(result, l.policies)
	return result
}

// ImportFromYAML parses YAML and stores policies in the database.
func (l *Loader) ImportFromYAML(data []byte) ([]Policy, error) {
	var policies []Policy
	if err := yaml.Unmarshal(data, &policies); err != nil {
		// Try single policy.
		var single Policy
		if err2 := yaml.Unmarshal(data, &single); err2 != nil {
			return nil, fmt.Errorf("parsing YAML: %w (also tried single: %w)", err, err2)
		}
		policies = []Policy{single}
	}

	ctx := context.Background()
	for _, p := range policies {
		rulesYAML, err := yaml.Marshal(p)
		if err != nil {
			return nil, fmt.Errorf("marshaling policy %s: %w", p.ID, err)
		}
		enabled := p.IsEnabled()
		record := &database.PolicyRecord{
			ID:          p.ID,
			Name:        p.Name,
			Description: p.Description,
			Priority:    p.Priority,
			Enabled:     enabled,
			Source:      "db",
			RulesYAML:   string(rulesYAML),
		}
		record.CreatedAt = record.UpdatedAt
		if err := l.store.CreatePolicy(ctx, record); err != nil {
			// Try update if exists.
			record.UpdatedAt = record.CreatedAt
			if err2 := l.store.UpdatePolicy(ctx, record); err2 != nil {
				return nil, fmt.Errorf("storing policy %s: create=%w update=%w", p.ID, err, err2)
			}
		}
	}

	// Reload.
	if err := l.Load(); err != nil {
		return nil, fmt.Errorf("reloading after import: %w", err)
	}

	return policies, nil
}

// ExportToYAML exports all policies as YAML.
func (l *Loader) ExportToYAML() ([]byte, error) {
	policies := l.GetPolicies()
	return yaml.Marshal(policies)
}

func (l *Loader) loadFromDir() ([]Policy, error) {
	if l.policiesDir == "" {
		return nil, nil
	}

	entries, err := os.ReadDir(l.policiesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading policies dir: %w", err)
	}

	var policies []Policy
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := filepath.Ext(entry.Name())
		if ext != ".yaml" && ext != ".yml" {
			continue
		}

		data, err := os.ReadFile(filepath.Join(l.policiesDir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", entry.Name(), err)
		}

		// Try a list of policies first, then a single policy.
		var list []Policy
		if err := yaml.Unmarshal(data, &list); err == nil && len(list) > 0 {
			for i := range list {
				if list[i].ID == "" {
					list[i].ID = fmt.Sprintf("%s#%d", entry.Name(), i)
				}
				policies = append(policies, list[i])
			}
			continue
		}

		var p Policy
		if err := yaml.Unmarshal(data, &p); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", entry.Name(), err)
		}

		if p.ID == "" {
			p.ID = entry.Name()
		}
		policies = append(policies, p)
	}

	return policies, nil
}

func (l *Loader) loadFromDB() ([]Policy, error) {
	if l.store == nil {
		return nil, nil
	}

	records, err := l.store.ListPolicies(context.Background())
	if err != nil {
		return nil, err
	}

	var policies []Policy
	for _, r := range records {
		if !r.Enabled {
			continue
		}
		var p Policy
		if err := yaml.Unmarshal([]byte(r.RulesYAML), &p); err != nil {
			slog.Warn("skipping malformed db policy", "id", r.ID, "error", err)
			continue
		}
		// Ensure the DB record's metadata takes precedence.
		p.ID = r.ID
		p.Name = r.Name
		p.Priority = r.Priority
		policies = append(policies, p)
	}

	return policies, nil
}
