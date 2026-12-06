package toolchain

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/luckyfoxdesign/vuelta/internal/config"
	"github.com/luckyfoxdesign/vuelta/internal/dockerexec"
	"github.com/luckyfoxdesign/vuelta/internal/testfixture"
	scannerimages "github.com/luckyfoxdesign/vuelta/scanner-images"
)

// buildTrustSnapshot records the CA secret while the fake build runs, before
// buildDefault removes the temporary file.
type buildTrustSnapshot struct {
	secrets []string
	ca      []byte
	srcPath string
}

type cacheDocker struct {
	mu             sync.Mutex
	images         map[string]string
	builds         int
	buildDirs      []string
	buildArgs      [][]string
	buildTrust     []buildTrustSnapshot
	smokes         int
	fail           bool
	failDetail     string
	failStdout     string
	failErr        error
	platform       string
	metadataUser   string
	scannerVersion string
	buildxProbes   int
	noBuildx       bool
}

func (d *cacheDocker) Path() (string, error) { return "/usr/bin/docker", nil }

func (d *cacheDocker) Run(_ context.Context, request dockerexec.Request) (dockerexec.Result, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(request.Args) >= 3 && request.Args[0] == "image" && request.Args[1] == "inspect" {
		imageID, ok := d.images[request.Args[len(request.Args)-1]]
		if !ok {
			return dockerexec.Result{}, errors.New("not found")
		}
		if len(request.Args) >= 5 && request.Args[2] == "--format" && request.Args[3] != "{{.Id}}" {
			platform := strings.SplitN(d.platform, "/", 2)
			metadata, _ := json.Marshal(builtImageMetadata{ID: imageID, OS: platform[0], Architecture: platform[1], User: d.metadataUser})
			return dockerexec.Result{Stdout: metadata}, nil
		}
		return dockerexec.Result{Stdout: []byte(imageID + "\n")}, nil
	}
	if len(request.Args) == 2 && request.Args[0] == "buildx" && request.Args[1] == "version" {
		d.buildxProbes++
		if d.noBuildx {
			return dockerexec.Result{Stderr: []byte("docker: unknown command: docker buildx")}, errors.New("buildx unavailable")
		}
		return dockerexec.Result{}, nil
	}
	if len(request.Args) > 0 && request.Args[0] == "build" {
		d.buildDirs = append(d.buildDirs, request.Dir)
		d.buildArgs = append(d.buildArgs, append([]string(nil), request.Args...))
		snapshot := buildTrustSnapshot{}
		for index, argument := range request.Args {
			if argument != "--secret" || index+1 >= len(request.Args) {
				continue
			}
			value := request.Args[index+1]
			snapshot.secrets = append(snapshot.secrets, value)
			if _, src, ok := strings.Cut(value, ",src="); ok {
				snapshot.srcPath = src
				snapshot.ca, _ = os.ReadFile(src)
			}
		}
		d.buildTrust = append(d.buildTrust, snapshot)
		if d.fail {
			err := d.failErr
			if err == nil {
				err = errors.New("build failed")
			}
			return dockerexec.Result{
				Stdout: []byte(d.failStdout), Stderr: []byte(d.failDetail),
			}, err
		}
		d.builds++
		for index, argument := range request.Args {
			switch {
			case argument == "--platform" && index+1 < len(request.Args):
				d.platform = request.Args[index+1]
			case argument == "--iidfile" && index+1 < len(request.Args):
				imageID := "sha256:" + strings.Repeat("a", 64)
				d.images[imageID] = imageID
				if err := os.WriteFile(request.Args[index+1], []byte(imageID+"\n"), 0o600); err != nil {
					return dockerexec.Result{}, err
				}
			case strings.HasPrefix(argument, "NCU_VERSION="):
				d.scannerVersion = strings.TrimPrefix(argument, "NCU_VERSION=")
			}
		}
		return dockerexec.Result{}, nil
	}
	if len(request.Args) == 4 && request.Args[0] == "image" && request.Args[1] == "tag" {
		imageID, ok := d.images[request.Args[2]]
		if !ok {
			return dockerexec.Result{}, errors.New("source image not found")
		}
		d.images[request.Args[3]] = imageID
		return dockerexec.Result{}, nil
	}
	if len(request.Args) > 0 && request.Args[0] == "run" {
		d.smokes++
		return dockerexec.Result{Combined: []byte(d.scannerVersion + "\n")}, nil
	}
	return dockerexec.Result{}, errors.New("unexpected docker request")
}

func TestPrepareBuildCacheUsesContentHash(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"engines":{"node":"24.x"},"packageManager":"npm@11.4.2"}`)
	write(t, root, "package-lock.json", `{"lockfileVersion":3}`)
	workspace := config.Workspace{Path: root, Stack: config.StackNode, PackageManager: "npm", Platform: "linux/amd64"}
	docker := &cacheDocker{images: map[string]string{}, metadataUser: "10001:10001"}

	first, err := Prepare(context.Background(), workspace, config.Config{}, docker, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Prepare(context.Background(), workspace, config.Config{}, docker, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Built || first.Cached || second.Built || !second.Cached || docker.builds != 1 || docker.smokes != 1 || first.CacheKey != second.CacheKey {
		t.Fatalf("first=%#v second=%#v builds=%d", first, second, docker.builds)
	}
	if first.Identity.Source != SourceDefault || first.Identity.ImageID != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("identity = %#v", first.Identity)
	}

	write(t, root, "package.json", `{"engines":{"node":"24.x"},"packageManager":"npm@11.5.0"}`)
	changed, err := Prepare(context.Background(), workspace, config.Config{}, docker, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !changed.Built || changed.CacheKey == first.CacheKey || docker.builds != 2 {
		t.Fatalf("changed=%#v builds=%d", changed, docker.builds)
	}
}

func TestPrepareReportsBuildFailure(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"engines":{"node":"22.x"}}`)
	write(t, root, "package-lock.json", `{"lockfileVersion":3}`)
	workspace := config.Workspace{Path: root, Stack: config.StackNode, PackageManager: "npm", Platform: "linux/arm64"}
	_, err := Prepare(context.Background(), workspace, config.Config{}, &cacheDocker{images: map[string]string{}, metadataUser: "10001:10001", fail: true}, nil)
	var buildErr *BuildError
	if !errors.As(err, &buildErr) || buildErr.Kind != BuildFailureDocker {
		t.Fatalf("Prepare error = %v", err)
	}
}

func TestPrepareRequiresBuildKitBeforeBuilding(t *testing.T) {
	docker := &cacheDocker{images: map[string]string{}, metadataUser: "10001:10001", noBuildx: true}
	_, err := Prepare(context.Background(), npmWorkspace(t), config.Config{}, docker, nil)
	var buildErr *BuildError
	if !errors.As(err, &buildErr) || buildErr.Kind != BuildFailureBuildKitUnavailable {
		t.Fatalf("Prepare error = %v", err)
	}
	if !strings.Contains(err.Error(), "buildx is unavailable") || !strings.Contains(err.Error(), "BuildKit") {
		t.Fatalf("error does not name BuildKit: %v", err)
	}
	if docker.buildxProbes != 1 || len(docker.buildArgs) != 0 {
		t.Fatalf("probes=%d builds=%q; legacy builder must not run", docker.buildxProbes, docker.buildArgs)
	}
}

func TestPrepareProbesBuildKitOnlyWhenBuilding(t *testing.T) {
	workspace := npmWorkspace(t)
	docker := &cacheDocker{images: map[string]string{}, metadataUser: "10001:10001"}
	for range 2 {
		if _, err := Prepare(context.Background(), workspace, config.Config{}, docker, nil); err != nil {
			t.Fatal(err)
		}
	}
	if docker.buildxProbes != 1 || docker.builds != 1 {
		t.Fatalf("probes=%d builds=%d", docker.buildxProbes, docker.builds)
	}
}

func TestPrepareClassifiesPNPMBuildFailures(t *testing.T) {
	tests := []struct {
		name, detail, stdout string
		err                  error
		want                 BuildFailureKind
	}{
		{"missing version", "npm error code ETARGET\nNo matching version found for pnpm@10.999.0", "", errors.New("build failed"), BuildFailureVersionUnavailable},
		{"registry network", "npm error network request to registry failed with EAI_AGAIN", "", errors.New("build failed"), BuildFailureRegistry},
		{"buildkit stdout", "", "#9 ERROR: process did not complete successfully", errors.New("build failed"), BuildFailureDocker},
		{"cancelled", "", "", context.Canceled, BuildFailureCancelled},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "package.json", `{"engines":{"node":"22.x"},"packageManager":"pnpm@10.14.0"}`)
			write(t, root, "pnpm-lock.yaml", `lockfileVersion: '9.0'`)
			workspace := config.Workspace{Path: root, Stack: config.StackNode, PackageManager: "pnpm", Platform: "linux/amd64"}
			docker := &cacheDocker{
				images: map[string]string{}, metadataUser: "10001:10001",
				fail: true, failDetail: testCase.detail,
				failStdout: testCase.stdout, failErr: testCase.err,
			}
			_, err := Prepare(context.Background(), workspace, config.Config{}, docker, nil)
			var buildErr *BuildError
			if !errors.As(err, &buildErr) || buildErr.Kind != testCase.want ||
				buildErr.Manager != "pnpm" || buildErr.Version != "10.14.0" ||
				len(buildErr.Detail) > 1024 {
				t.Fatalf("Prepare error = %#v, %v", buildErr, err)
			}
			if len(docker.buildDirs) != 1 {
				t.Fatalf("build directories = %q", docker.buildDirs)
			}
			if _, statErr := os.Stat(docker.buildDirs[0]); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("temporary build directory remains after failure: %v", statErr)
			}
		})
	}
}

func TestPrepareCoalescesConcurrentContentAddressedBuilds(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"engines":{"node":"24.x"},"packageManager":"npm@11.4.2"}`)
	write(t, root, "package-lock.json", `{"lockfileVersion":3}`)
	workspace := config.Workspace{Path: root, Stack: config.StackNode, PackageManager: "npm", Platform: "linux/amd64"}
	docker := &cacheDocker{images: map[string]string{}, metadataUser: "10001:10001"}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := Prepare(context.Background(), workspace, config.Config{}, docker, nil)
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if docker.builds != 1 || docker.smokes != 1 {
		t.Fatalf("builds=%d smokes=%d, want one validated build", docker.builds, docker.smokes)
	}
}

func TestPNPMScannerImageDisablesLifecycleScriptsAndRunsNonRoot(t *testing.T) {
	data, err := scannerimages.Files.ReadFile("node-pnpm.Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, required := range []string{
		"--ignore-scripts", "npm_config_ignore_scripts=true",
		"PNPM_CONFIG_IGNORE_SCRIPTS=true", "USER 10001:10001",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("node-pnpm.Dockerfile missing %q", required)
		}
	}
}

func TestPrepareRejectsScannerContractBeforePublishingCacheTag(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"engines":{"node":"22.x"}}`)
	write(t, root, "package-lock.json", `{"lockfileVersion":3}`)
	workspace := config.Workspace{Path: root, Stack: config.StackNode, PackageManager: "npm", Platform: "linux/amd64"}
	docker := &cacheDocker{images: map[string]string{}, metadataUser: "0:0"}
	_, err := Prepare(context.Background(), workspace, config.Config{}, docker, nil)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("Prepare error = %v", err)
	}
	for image := range docker.images {
		if strings.HasPrefix(image, "vuelta-scanner-cache:") {
			t.Fatalf("invalid image was published as %q", image)
		}
	}
}

func TestMatchesScannerVersion(t *testing.T) {
	for _, testCase := range []struct {
		stack, manager, scanner, version, output string
		want                                     bool
	}{
		{"node", "npm", "ncu", "22.2.9", "22.2.9", true},
		{"node", "pnpm", "pnpm", "9.15.0", "9.15.0", true},
		{"python", "poetry", "poetry", "2.1.1", "Poetry (version 2.1.1)", true},
		{"python", "uv", "uv", "0.6.14", "uv 0.6.14 (abcdef 2025-01-01)", true},
		{"python", "uv", "uv", "0.6.14", "uv 0.6.140", false},
		{"unknown", "manager", "unknown", "1.0.0", "1.0.0", false},
	} {
		profile := config.ToolchainProfile{
			Stack: testCase.stack, PackageManager: testCase.manager,
			Scanner: testCase.scanner, ScannerVersion: testCase.version,
		}
		if got := matchesScannerVersion(profile, testCase.output); got != testCase.want {
			t.Fatalf("matchesScannerVersion(%q, %q, %q) = %t", testCase.scanner, testCase.version, testCase.output, got)
		}
	}
}

func npmWorkspace(t *testing.T) config.Workspace {
	t.Helper()
	root := t.TempDir()
	write(t, root, "package.json", `{"engines":{"node":"22.x"}}`)
	write(t, root, "package-lock.json", `{"lockfileVersion":3}`)
	return config.Workspace{Path: root, Stack: config.StackNode, PackageManager: "npm", Platform: "linux/amd64"}
}

// caDir avoids t.TempDir: test names may contain words such as "secret"
// that machine CA admission correctly rejects as credential-shaped paths.
func caDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "vuelta-ca-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func writePublicCA(t *testing.T) (string, []byte) {
	t.Helper()
	data := testfixture.PublicCA(t)
	name := filepath.Join(caDir(t), "proxy-ca.crt")
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(name, 0o644); err != nil {
		t.Fatal(err)
	}
	return name, data
}

func caConfig(name string) config.Config {
	var cfg config.Config
	cfg.Update.Egress.CACertificateFile = name
	return cfg
}

func TestBuildDefaultDoesNotForcePullAndCarriesNoCAByDefault(t *testing.T) {
	docker := &cacheDocker{images: map[string]string{}, metadataUser: "10001:10001"}
	if _, err := Prepare(context.Background(), npmWorkspace(t), config.Config{}, docker, nil); err != nil {
		t.Fatal(err)
	}
	if len(docker.buildArgs) != 1 || len(docker.buildTrust) != 1 {
		t.Fatalf("builds = %d", len(docker.buildArgs))
	}
	for _, argument := range docker.buildArgs[0] {
		if argument == "--pull" || strings.HasPrefix(argument, "--pull=") || argument == "--secret" {
			t.Fatalf("build argv contains %q: %q", argument, docker.buildArgs[0])
		}
	}
	if snapshot := docker.buildTrust[0]; len(snapshot.secrets) != 0 {
		t.Fatalf("unset CA build secrets = %q", snapshot.secrets)
	}
}

func TestBuildDefaultPassesAdmittedCAOnlyAsBuildSecret(t *testing.T) {
	name, data := writePublicCA(t)
	docker := &cacheDocker{images: map[string]string{}, metadataUser: "10001:10001"}
	prepared, err := Prepare(context.Background(), npmWorkspace(t), caConfig(name), docker, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(docker.buildTrust) != 1 || len(docker.buildTrust[0].secrets) != 1 || string(docker.buildTrust[0].ca) != string(data) {
		t.Fatalf("build trust = %#v", docker.buildTrust)
	}
	snapshot := docker.buildTrust[0]
	if !strings.HasPrefix(snapshot.secrets[0], "id="+buildCASecretID+",src=") {
		t.Fatalf("secret = %q", snapshot.secrets[0])
	}
	if snapshot.srcPath == name || strings.HasPrefix(snapshot.srcPath, docker.buildDirs[0]) {
		t.Fatalf("secret source %q must be a temporary copy outside the build context", snapshot.srcPath)
	}
	for _, argument := range docker.buildArgs[0] {
		if strings.Contains(argument, name) || strings.Contains(argument, "CERTIFICATE") {
			t.Fatalf("CA leaked into build argv: %q", docker.buildArgs[0])
		}
	}
	if _, statErr := os.Stat(snapshot.srcPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("temporary build CA remains: %v", statErr)
	}

	plain, err := Prepare(context.Background(), npmWorkspace(t), config.Config{}, &cacheDocker{images: map[string]string{}, metadataUser: "10001:10001"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.CacheKey != plain.CacheKey {
		t.Fatalf("CA changed cache key: %s != %s", prepared.CacheKey, plain.CacheKey)
	}
}

func TestBuildDefaultRejectsInvalidCABeforeBuilding(t *testing.T) {
	name := filepath.Join(caDir(t), "proxy-ca.crt")
	if err := os.WriteFile(name, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(name, 0o644); err != nil {
		t.Fatal(err)
	}
	docker := &cacheDocker{images: map[string]string{}, metadataUser: "10001:10001"}
	_, err := Prepare(context.Background(), npmWorkspace(t), caConfig(name), docker, nil)
	if err == nil || !strings.Contains(err.Error(), "only public CA certificates") || strings.Contains(err.Error(), "not a certificate") {
		t.Fatalf("Prepare error = %v", err)
	}
	if len(docker.buildArgs) != 0 {
		t.Fatalf("build ran with invalid CA: %q", docker.buildArgs)
	}
}

func TestCachedImageSkipsCAAdmission(t *testing.T) {
	workspace := npmWorkspace(t)
	docker := &cacheDocker{images: map[string]string{}, metadataUser: "10001:10001"}
	if _, err := Prepare(context.Background(), workspace, config.Config{}, docker, nil); err != nil {
		t.Fatal(err)
	}
	cached, err := Prepare(context.Background(), workspace, caConfig(filepath.Join(caDir(t), "missing.crt")), docker, nil)
	if err != nil || !cached.Cached || docker.builds != 1 {
		t.Fatalf("cached=%#v builds=%d err=%v", cached, docker.builds, err)
	}
}

func TestScannerDockerfilesMakeNoFrontendRequest(t *testing.T) {
	entries, err := embeddedEntries()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name, ".Dockerfile") && strings.Contains(string(entry.Data), "# syntax=") {
			t.Fatalf("%s pins a remote BuildKit frontend", entry.Name)
		}
	}
}

func TestNodeDockerfilesMountCAOnlyForInstallStep(t *testing.T) {
	for _, name := range []string{"node-ncu.Dockerfile", "node-pnpm.Dockerfile"} {
		data, err := scannerimages.Files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		mount := "RUN --mount=type=secret,id=" + buildCASecretID + ",required=false"
		if strings.Count(text, "--mount=type=secret") != 1 || !strings.Contains(text, mount) {
			t.Fatalf("%s must mount the optional CA secret exactly once", name)
		}
		if !strings.Contains(text, "NODE_EXTRA_CA_CERTS=/run/secrets/"+buildCASecretID) {
			t.Fatalf("%s does not add the CA to Node's trust for install", name)
		}
		for _, forbidden := range []string{"ENV NODE_EXTRA_CA_CERTS", "COPY", "ADD ", "strict-ssl", "NODE_TLS_REJECT_UNAUTHORIZED"} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("%s contains %q", name, forbidden)
			}
		}
	}
}
