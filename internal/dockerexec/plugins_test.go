package dockerexec

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// buildxBundle mimics OrbStack's layout: docker-buildx is a symlink to a
// multi-call binary inside an application bundle.
func buildxBundle(t *testing.T, mode os.FileMode) (link, target string) {
	t.Helper()
	dir := t.TempDir()
	target = filepath.Join(dir, "docker-tools")
	if err := os.WriteFile(target, []byte("#!/bin/sh\nexit 0\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, mode); err != nil {
		t.Fatal(err)
	}
	link = filepath.Join(dir, buildxPluginName)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	target, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatal(err)
	}
	return link, target
}

func pluginExecutor(t *testing.T, layout pluginLayout) (*Executor, string) {
	t.Helper()
	configDir := filepath.Join(t.TempDir(), "docker-config")
	executor := New(Options{
		Resolver:  func(string) (string, error) { return executable(t, 0o755), nil },
		ConfigDir: configDir, Endpoint: testEndpoint(), EndpointValidator: testEndpointValidator,
		CommandRunner: func(_ context.Context, _ string, request Request, _ []string) (Result, error) {
			if result, ok := daemonProbeResult(request); ok {
				return result, nil
			}
			return Result{}, nil
		},
		plugins: &layout,
	})
	return executor, configDir
}

func pluginEntries(t *testing.T, configDir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(configDir, "cli-plugins"))
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestDefaultPluginLayoutAddsBundleCandidatesOnlyOnDarwin(t *testing.T) {
	if linux := defaultPluginLayout("linux"); len(linux.BuildxCandidates) != 0 || len(linux.SystemDirs) == 0 {
		t.Fatalf("linux layout = %#v", linux)
	}
	darwin := defaultPluginLayout("darwin")
	if len(darwin.BuildxCandidates) == 0 {
		t.Fatal("darwin layout has no buildx candidates")
	}
	for _, candidate := range darwin.BuildxCandidates {
		if !filepath.IsAbs(candidate) || filepath.Base(candidate) != buildxPluginName {
			t.Fatalf("candidate %q must be an absolute docker-buildx path", candidate)
		}
		if strings.Contains(candidate, ".docker") || strings.HasPrefix(candidate, "/Users/") || strings.HasPrefix(candidate, "/home/") {
			t.Fatalf("candidate %q searches a user Docker config", candidate)
		}
	}
}

func TestExecutorExposesOnlyVerifiedBuildxPlugin(t *testing.T) {
	link, target := buildxBundle(t, 0o755)
	executor, configDir := pluginExecutor(t, pluginLayout{
		SystemDirs:       []string{t.TempDir()},
		BuildxCandidates: []string{filepath.Join(t.TempDir(), buildxPluginName), link},
	})
	if _, err := executor.Run(context.Background(), Request{Args: []string{"ps"}}); err != nil {
		t.Fatal(err)
	}
	if names := pluginEntries(t, configDir); len(names) != 1 || names[0] != buildxPluginName {
		t.Fatalf("plugin entries = %v", names)
	}
	exposed, err := os.Readlink(filepath.Join(configDir, "cli-plugins", buildxPluginName))
	if err != nil || exposed != target {
		t.Fatalf("exposed plugin = %q, %v; want verified target %q", exposed, err, target)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "config.json"))
	if err != nil || string(data) != "{}\n" {
		t.Fatalf("config.json = %q, %v; must stay empty", data, err)
	}
}

func TestExecutorSkipsUnsafeBuildxCandidates(t *testing.T) {
	writable, _ := buildxBundle(t, 0o775)
	nonExecutable, _ := buildxBundle(t, 0o644)
	safe, target := buildxBundle(t, 0o755)
	relative := buildxPluginName
	misnamedDir := t.TempDir()
	misnamed := filepath.Join(misnamedDir, "docker-tools")
	if err := os.WriteFile(misnamed, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	executor, configDir := pluginExecutor(t, pluginLayout{
		BuildxCandidates: []string{writable, nonExecutable, relative, misnamed, safe},
	})
	if err := executor.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	exposed, err := os.Readlink(filepath.Join(configDir, "cli-plugins", buildxPluginName))
	if err != nil || exposed != target {
		t.Fatalf("exposed plugin = %q, %v; want first safe candidate %q", exposed, err, target)
	}
}

func TestExecutorExposesNothingWhenNoCandidateIsSafe(t *testing.T) {
	writable, _ := buildxBundle(t, 0o775)
	executor, configDir := pluginExecutor(t, pluginLayout{BuildxCandidates: []string{writable}})
	if err := executor.Verify(context.Background()); err != nil {
		t.Fatalf("missing buildx must not fail the boundary: %v", err)
	}
	if names := pluginEntries(t, configDir); len(names) != 0 {
		t.Fatalf("plugin entries = %v; want none", names)
	}
}

func TestExecutorKeepsSystemBuildxPluginBehavior(t *testing.T) {
	systemDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(systemDir, buildxPluginName), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	bundle, _ := buildxBundle(t, 0o755)
	executor, configDir := pluginExecutor(t, pluginLayout{
		SystemDirs: []string{systemDir}, BuildxCandidates: []string{bundle},
	})
	if err := executor.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if names := pluginEntries(t, configDir); len(names) != 0 {
		t.Fatalf("plugin entries = %v; a system buildx must not be shadowed", names)
	}
}

func TestExecutorRejectsBuildxReplacedAfterVerification(t *testing.T) {
	link, target := buildxBundle(t, 0o755)
	executor, _ := pluginExecutor(t, pluginLayout{BuildxCandidates: []string{link}})
	if err := executor.Verify(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := executor.Run(context.Background(), Request{Args: []string{"build", "."}})
	if err == nil || !strings.Contains(err.Error(), "buildx plugin changed after verification") {
		t.Fatalf("expected replaced plugin rejection, got %v", err)
	}
}

func TestExecutorRejectsUnexpectedPluginEntries(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "docker-config")
	if err := os.MkdirAll(filepath.Join(configDir, "cli-plugins"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "cli-plugins", "docker-compose"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	executor := New(Options{
		Resolver:  func(string) (string, error) { return executable(t, 0o755), nil },
		ConfigDir: configDir, Endpoint: testEndpoint(), EndpointValidator: testEndpointValidator,
		plugins: &pluginLayout{},
	})
	if _, err := executor.Path(); err == nil || !strings.Contains(err.Error(), "unexpected entries") {
		t.Fatalf("expected unexpected plugin rejection, got %v", err)
	}
}

func TestExecutorReplacesStaleBuildxLink(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "docker-config")
	if err := os.MkdirAll(filepath.Join(configDir, "cli-plugins"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/nonexistent/docker-buildx", filepath.Join(configDir, "cli-plugins", buildxPluginName)); err != nil {
		t.Fatal(err)
	}
	executor := New(Options{
		Resolver:  func(string) (string, error) { return executable(t, 0o755), nil },
		ConfigDir: configDir, Endpoint: testEndpoint(), EndpointValidator: testEndpointValidator,
		plugins: &pluginLayout{},
	})
	if _, err := executor.Path(); err != nil {
		t.Fatal(err)
	}
	if names := pluginEntries(t, configDir); len(names) != 0 {
		t.Fatalf("stale plugin link kept: %v", names)
	}
}
