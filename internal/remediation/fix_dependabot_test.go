package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luckyfoxdesign/vuelta/internal/config"
	"github.com/luckyfoxdesign/vuelta/internal/vulnscan"
)

func dependabotAlert(affectedRange, fixed string) vulnscan.Finding {
	return vulnscan.Finding{ID: "GHSA-test", Package: "demo", FixedVersion: fixed, Severity: "HIGH", Target: "package-lock.json",
		Source: dependabotSource, Ecosystem: "npm", AffectedRange: affectedRange}
}

// TestRunRepairsDependabotOnlyAfterLocalVerification drives a node project
// whose lockfile lists the comma-separated installed versions of "demo".
// Repository alerts never change during the run, as on GitHub before a push.
func TestRunRepairsDependabotOnlyAfterLocalVerification(t *testing.T) {
	const original = `{"dependencies":{"demo":"1.0.0"}}`
	for _, tc := range []struct {
		name       string
		lock       string
		alert      vulnscan.Finding
		advisories map[string][]vulnscan.Finding // keyed by package@version
		lookupErr  error
		wantReason string // empty means repaired
		wantFinal  string
		wantLookup []string
	}{
		{
			name: "single installed version inside the range", lock: "1.0.0",
			alert: dependabotAlert(">= 1.0.0, < 1.0.1", "1.0.1"), wantFinal: "1.0.1", wantLookup: []string{"demo@1.0.1"},
		},
		{
			name: "candidate retries past a newly reported advisory", lock: "1.0.0",
			alert:      dependabotAlert(">= 1.0.0, < 1.0.1", "1.0.1"),
			advisories: map[string][]vulnscan.Finding{"demo@1.0.1": {{ID: "GHSA-next", Package: "demo", FixedVersion: "1.0.2", Source: dependabotSource}}},
			wantFinal:  "1.0.2", wantLookup: []string{"demo@1.0.1", "demo@1.0.2"},
		},
		{
			name: "candidate keeps a vulnerability without a fix", lock: "1.0.0",
			alert:      dependabotAlert(">= 1.0.0, < 1.0.1", "1.0.1"),
			advisories: map[string][]vulnscan.Finding{"demo@1.0.1": {{ID: "GHSA-next", Package: "demo", Source: dependabotSource}}},
			wantReason: "candidate_rejected", wantLookup: []string{"demo@1.0.1"},
		},
		{
			name: "advisory lookup unavailable", lock: "1.0.0",
			alert: dependabotAlert(">= 1.0.0, < 1.0.1", "1.0.1"), lookupErr: errors.New("GitHub unavailable"),
			wantReason: "candidate_rejected", wantLookup: []string{"demo@1.0.1"},
		},
		{
			name: "candidate still inside the range", lock: "1.0.0",
			alert:      dependabotAlert(">= 1.0.0, < 1.0.2", "1.0.1"),
			wantReason: "candidate_rejected", wantLookup: []string{"demo@1.0.1"},
		},
		{name: "two installed versions", lock: "1.0.0,0.9.0", alert: dependabotAlert(">= 0.9.0, < 1.0.1", "1.0.1"), wantReason: "source_requires_local_verification"},
		{name: "package absent from lockfile", lock: "", alert: dependabotAlert("< 1.0.1", "1.0.1"), wantReason: "source_requires_local_verification"},
		{name: "installed version outside the range", lock: "1.0.0", alert: dependabotAlert(">= 1.0.5, < 1.0.6", "1.0.6"), wantReason: "not_in_affected_range"},
		{name: "unsupported range grammar", lock: "1.0.0", alert: dependabotAlert("^1.0.0", "1.0.1"), wantReason: "source_requires_local_verification"},
		{name: "non-numeric installed version", lock: "1.0.0-beta", alert: dependabotAlert("< 1.0.1", "1.0.1"), wantReason: "unsupported_installed_version"},
		{
			name: "alert from another ecosystem", lock: "1.0.0",
			alert:      func() vulnscan.Finding { f := dependabotAlert("< 1.0.1", "1.0.1"); f.Ecosystem = "pip"; return f }(),
			wantReason: "source_requires_local_verification",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			originals := map[string]string{"package.json": original, "package-lock.json": tc.lock}
			for name, value := range originals {
				if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var lookups []string
			installs := 0
			engine := Engine{
				Prepare: func(context.Context, config.Workspace, config.Config) (config.ToolchainProfile, error) {
					return config.ToolchainProfile{}, nil
				},
				Scan: func(_ context.Context, _ string, _ config.Workspace, _ config.Config, tracked bool) (vulnscan.Report, error) {
					if !tracked {
						t.Fatal("Dependabot candidates must not be rescanned through repository alerts")
					}
					return vulnscan.Report{Findings: []vulnscan.Finding{tc.alert}}, nil
				},
				Command: func(_ context.Context, _ config.ToolchainProfile, args []string, path string) (string, error) {
					lock := filepath.Join(path, "package-lock.json")
					if len(args) > 1 && args[1] == "install" {
						installs++
						if path == root {
							t.Fatal("mutation ran in the project instead of a private copy")
						}
						data, err := os.ReadFile(filepath.Join(path, "package.json"))
						if err != nil {
							return "", err
						}
						var manifest struct {
							Dependencies map[string]string `json:"dependencies"`
						}
						if err = json.Unmarshal(data, &manifest); err != nil {
							return "", err
						}
						return "", os.WriteFile(lock, []byte(manifest.Dependencies["demo"]), 0600)
					}
					data, err := os.ReadFile(lock)
					if err != nil {
						return "", err
					}
					if len(data) == 0 {
						return `{}`, nil
					}
					versions, _ := json.Marshal(strings.Split(string(data), ","))
					return `{"demo":{"direct":true,"versions":` + string(versions) + `}}`, nil
				},
				Advisories: func(_ context.Context, _ config.Config, ecosystemName string, packages map[string][]string) ([]vulnscan.Finding, error) {
					if ecosystemName != "npm" {
						t.Fatalf("wrong advisory ecosystem: %q", ecosystemName)
					}
					var found []vulnscan.Finding
					for name, versions := range packages {
						for _, version := range versions {
							lookups = append(lookups, name+"@"+version)
							found = append(found, tc.advisories[name+"@"+version]...)
						}
					}
					return found, tc.lookupErr
				},
			}
			cfg := config.Config{VulnScan: config.VulnScanConfig{DependencySource: dependabotSource}}
			result, err := engine.Run(context.Background(), config.Workspace{Path: root, Stack: "node", PackageManager: "npm"}, cfg, Options{})
			if !slices.Equal(lookups, tc.wantLookup) {
				t.Fatalf("advisory lookups = %v, want %v", lookups, tc.wantLookup)
			}
			if tc.wantReason == "" {
				if err != nil || len(result.Fixed) != 1 || result.Fixed[0].TargetVersion != tc.wantFinal || len(result.Skipped) != 0 ||
					!slices.Equal(result.ChangedFiles, []string{"package-lock.json", "package.json"}) {
					t.Fatalf("repair failed: %+v, %v", result, err)
				}
				// The repository alert stays open until the change is pushed.
				if len(result.Rescan) != 1 || result.Rescan[0].ID != "GHSA-test" {
					t.Fatalf("rescan must report the repository view: %+v", result.Rescan)
				}
				originals["package.json"] = `{"dependencies":{"demo":"` + tc.wantFinal + `"}}`
				originals["package-lock.json"] = tc.wantFinal
			} else {
				if len(result.Fixed) != 0 || len(result.ChangedFiles) != 0 || len(result.Skipped) != 1 || result.Skipped[0].Reason != tc.wantReason {
					t.Fatalf("wrong skip: %+v, %v", result, err)
				}
				if (tc.wantReason == "candidate_rejected") != errors.Is(err, ErrPartial) {
					t.Fatalf("unexpected error: %v", err)
				}
				if tc.wantReason != "candidate_rejected" && installs != 0 {
					t.Fatalf("unverified finding started a mutation: %d installs", installs)
				}
			}
			for name, want := range originals {
				got, readErr := os.ReadFile(filepath.Join(root, name))
				if readErr != nil || !strings.Contains(string(got), want) || (name == "package-lock.json" && string(got) != want) {
					t.Fatalf("unexpected %s: %q, %v", name, got, readErr)
				}
			}
		})
	}
}
