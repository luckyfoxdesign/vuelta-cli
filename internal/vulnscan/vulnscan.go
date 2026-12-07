// Package vulnscan runs pinned Trivy and/or OSV-Scanner containers for CVE
// scanning of dependencies and built images.
package vulnscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/luckyfoxdesign/vuelta/internal/config"
	"github.com/luckyfoxdesign/vuelta/internal/containertrust"
	"github.com/luckyfoxdesign/vuelta/internal/dockerexec"
	"github.com/luckyfoxdesign/vuelta/internal/egress"
	"github.com/luckyfoxdesign/vuelta/internal/scancontainer"
	"github.com/luckyfoxdesign/vuelta/internal/scaninput"
)

// Output bounds for untrusted scanner output (F5-MED-008). Scanner stdout is
// a JSON report that must be parsed in full, so it gets a generous hard cap:
// exceeding it kills the docker client and fails the scan instead of parsing
// a truncated document. Stderr is diagnostics only and keeps a bounded tail.
const (
	scannerStdoutMaxBytes  = 64 << 20
	scannerStderrTailBytes = 64 << 10
)

// Finding is a normalized CVE/GHSA finding. It intentionally retains the
// installed and fixed versions so an audit can distinguish a remediation from
// a newly introduced or worsened issue.
type Finding struct {
	ID               string
	Package          string
	InstalledVersion string
	FixedVersion     string
	Severity         string
	Target           string
	Source           string
	Kind             string
	Image            string
	Aliases          []string
	Ecosystem        string
	Dependency       string
	// AffectedRange is the vulnerable version range from a source that does
	// not report installed versions (GitHub Dependabot). It is local repair
	// evidence only and is not part of the JSON finding contract.
	AffectedRange string `json:"-"`
}

// JSONFinding is the version-1 public finding contract. Empty fixed_versions
// means the selected source supplied no known fix, not that the scan failed.
type JSONFinding struct {
	ID               string   `json:"id"`
	Kind             string   `json:"kind"`
	Package          string   `json:"package"`
	InstalledVersion string   `json:"installed_version"`
	FixedVersions    []string `json:"fixed_versions"`
	Severity         string   `json:"severity"`
	Target           string   `json:"target"`
	Source           string   `json:"source"`
	Aliases          []string `json:"aliases,omitempty"`
	Ecosystem        string   `json:"ecosystem,omitempty"`
	Dependency       string   `json:"dependency,omitempty"`
	Image            string   `json:"image,omitempty"`
}

// NormalizeSeverity maps scanner labels to the public severity vocabulary.
func NormalizeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	default:
		return "unknown"
	}
}

// StructuredFindings returns an independently owned, deterministically ordered
// representation without changing the internal security gate's legacy fields.
func StructuredFindings(findings []Finding) []JSONFinding {
	result := make([]JSONFinding, 0, len(findings))
	for _, finding := range findings {
		kind := finding.Kind
		if kind == "" {
			kind = "package"
		}
		fixed := []string{}
		for _, version := range strings.Split(finding.FixedVersion, ",") {
			if version = strings.TrimSpace(version); version != "" {
				fixed = append(fixed, version)
			}
		}
		sort.Strings(fixed)
		aliases := append([]string(nil), finding.Aliases...)
		sort.Strings(aliases)
		dependency := finding.Dependency
		switch dependency {
		case "", "direct", "transitive", "unknown":
		default:
			dependency = "unknown"
		}
		result = append(result, JSONFinding{
			ID: finding.ID, Kind: kind, Package: finding.Package,
			InstalledVersion: finding.InstalledVersion, FixedVersions: fixed,
			Severity: NormalizeSeverity(finding.Severity), Target: finding.Target,
			Source: finding.Source, Aliases: aliases, Ecosystem: finding.Ecosystem,
			Dependency: dependency, Image: finding.Image,
		})
	}
	sort.Slice(result, func(i, j int) bool {
		left, _ := json.Marshal(result[i])
		right, _ := json.Marshal(result[j])
		return string(left) < string(right)
	})
	return result
}

// Key identifies the same affected package version across baseline and
// post-update scans.
func (f Finding) Key() string {
	return strings.Join([]string{f.ID, f.Package, f.InstalledVersion, f.Target, f.Source, f.Kind, f.Image}, "\x00")
}

// Ref is the safe, terse identifier suitable for a commit summary or
// notification; raw scanner output is never forwarded.
func (f Finding) Ref() string { return f.ID }

// Report is one complete local scanner run. A non-nil error always means the
// caller must fail closed; an empty Findings slice is valid only after a
// successfully parsed, fresh scanner report.
type Report struct {
	Findings         []Finding
	Suppressed       []Finding
	ImageResolutions []ImageResolution
	ImageSkips       []ImageSkip
	DatabaseCaches   []DatabaseCacheObservation
}

// ImageTier is the resolution ladder rung an image reference was scanned at.
type ImageTier int

const (
	// TierExactDigest is a digest already pinned in config or a Dockerfile/
	// compose file; scanned as-is, unchanged from prior behavior.
	TierExactDigest ImageTier = 1
	// TierExplicitTag is a tag reference explicitly declared as the deployed
	// artifact, either via compose "image:" or docker_images.runtime_images.
	TierExplicitTag ImageTier = 2
	// TierBaseImageTag is a Dockerfile "FROM <tag>" reference scanned as a
	// proxy for a built image ("build: ." in compose); the base image, not
	// the artifact actually deployed.
	TierBaseImageTag ImageTier = 3
)

// ImageResolution records what was actually scanned for one image intent at
// one platform: the configured/detected reference, the digest it resolved
// to, and the tier that resolution claim rests on.
type ImageResolution struct {
	Reference           string
	ResolvedDigest      string
	Platform            string
	Tier                ImageTier
	Dockerfile          string
	OSPackagesInstalled bool
	ResolvedAt          time.Time
}

// ImageSkip is a structured tier-4 capability outcome: an image intent that
// could not be resolved to any digest (unreachable registry, no image
// reference at all, or an unresolvable reference such as "FROM scratch").
// It is always a visible, structured outcome, never a bare warning string.
type ImageSkip struct {
	Reference string
	Reason    string
}

// Command runs a scanner command. It is injectable so scanner parsing and
// gate behavior can be tested without a daemon or a network connection.
type Command func(ctx context.Context, dir, name string, args ...string) ([]byte, error)

type databaseCommand func(
	ctx context.Context,
	bundle scaninput.Bundle,
	image string,
	egressConfig config.EgressConfig,
	databaseVolume string,
	initializeDatabase bool,
	name string,
	args ...string,
) ([]byte, error)

// ProgressFunc synchronously reports one observable scanner step. Callers
// must return quickly; a nil callback disables progress entirely.
type ProgressFunc func(detail string, done, total int)

// ScannerOption configures optional scanner observability without changing
// the Scan or ScanImages library contracts.
type ScannerOption func(*Scanner)

// WithDependencyProgress reports dependency input/scanner steps.
func WithDependencyProgress(progress ProgressFunc) ScannerOption {
	return func(scanner *Scanner) {
		scanner.dependencyProgress = progress
	}
}

// WithImageProgress reports image input and per-reference/platform steps.
func WithImageProgress(progress ProgressFunc) ScannerOption {
	return func(scanner *Scanner) {
		scanner.imageProgress = progress
	}
}

// WithImageFailure reports skipped image failures to a caller-owned diagnostic
// channel. Callers must redact diagnostics and keep them out of JSON stdout.
func WithImageFailure(report func(error)) ScannerOption {
	return func(scanner *Scanner) { scanner.imageFailure = report }
}

// Scanner invokes Trivy/OSV and validates their structured output.
type Scanner struct {
	Command Command
	Docker  dockerexec.Runner
	Now     func() time.Time
	// DatabaseBackoff is a test seam for cancellation-aware Trivy database
	// retry delays. Production callers leave it nil.
	DatabaseBackoff      func(context.Context, time.Duration) error
	allowUntrackedInputs bool
	dependencyProgress   ProgressFunc
	imageProgress        ProgressFunc
	imageFailure         func(error)
	database             *databaseSession
	databaseCommand      databaseCommand
	// Owned by one synchronous Scan/ScanImages/ScanBuiltImage invocation. Value
	// receiver copies share observations within that call, never between calls.
	databaseObservations map[string]DatabaseCacheObservation
}

// NewAdhocScanner returns the narrow scanner used only for an explicit
// unregistered directory. Registered pipeline callers use the zero-value
// Scanner, which always requires tracked inputs.
func NewAdhocScanner(command Command, options ...ScannerOption) Scanner {
	scanner := Scanner{Command: command, allowUntrackedInputs: true, database: &databaseSession{}}
	for _, option := range options {
		option(&scanner)
	}
	return scanner
}

// NewReadOnlyScanner returns the container scanner used by the read-only scan
// command. Scan inputs remain allowlisted and secret-like names are rejected,
// but Git tracking is deferred to snapshot creation so a dirty honest project
// can still receive vulnerability findings.
func NewReadOnlyScanner(options ...ScannerOption) Scanner {
	scanner := Scanner{allowUntrackedInputs: true, database: &databaseSession{}}
	for _, option := range options {
		option(&scanner)
	}
	return scanner
}

// NewTrackedScanner requires every admitted repository input to be tracked.
func NewTrackedScanner(options ...ScannerOption) Scanner {
	scanner := NewReadOnlyScanner(options...)
	scanner.allowUntrackedInputs = false
	return scanner
}

func (s Scanner) command(ctx context.Context, bundle scaninput.Bundle, image string, egressConfig config.EgressConfig, name string, args ...string) ([]byte, error) {
	return s.commandWithDatabase(ctx, bundle, image, egressConfig, "", false, name, args...)
}

func (s Scanner) commandWithDatabase(
	ctx context.Context,
	bundle scaninput.Bundle,
	image string,
	egressConfig config.EgressConfig,
	databaseVolume string,
	initializeDatabase bool,
	name string,
	args ...string,
) ([]byte, error) {
	if s.databaseCommand != nil {
		return s.databaseCommand(
			ctx, bundle, image, egressConfig, databaseVolume, initializeDatabase, name, args...,
		)
	}
	if s.Command != nil {
		private, err := scaninput.MaterializePrivate(ctx, bundle)
		if err != nil {
			return nil, err
		}
		output, commandErr := s.Command(ctx, private.Dir, name, args...)
		return output, errors.Join(commandErr, private.Close())
	}
	docker := s.Docker
	if docker == nil {
		docker = dockerexec.Default()
	}
	return dockerCommandWithDatabase(
		ctx, docker, bundle, image, egressConfig,
		databaseVolume, initializeDatabase, name, args...,
	)
}

// dockerCommand runs a scanner with no host mount. The minimal input archive
// is copied through stdin before the read-only container starts.
func dockerCommand(ctx context.Context, bundle scaninput.Bundle, image string, egressConfig config.EgressConfig, name string, args ...string) ([]byte, error) {
	return dockerCommandWith(ctx, dockerexec.Default(), bundle, image, egressConfig, name, args...)
}

func dockerCommandWith(ctx context.Context, docker dockerexec.Runner, bundle scaninput.Bundle, image string, egressConfig config.EgressConfig, name string, args ...string) ([]byte, error) {
	return dockerCommandWithDatabase(ctx, docker, bundle, image, egressConfig, "", false, name, args...)
}

func dockerCommandWithDatabase(
	ctx context.Context,
	docker dockerexec.Runner,
	bundle scaninput.Bundle,
	image string,
	egressConfig config.EgressConfig,
	databaseVolume string,
	initializeDatabase bool,
	name string,
	args ...string,
) ([]byte, error) {
	if !exactDigest.MatchString(image) {
		return nil, fmt.Errorf("scanner image %q is not pinned to an exact digest", image)
	}
	trustedCA, err := containertrust.Load(egressConfig.CACertificateFile)
	if err != nil {
		return nil, err
	}
	network, proxyURL, err := egress.ResolveWith(ctx, egressConfig, docker)
	if err != nil {
		return nil, err
	}
	toolEnvironment := ""
	if name == "trivy" {
		toolEnvironment = name
	}
	result, err := (scancontainer.Runner{Docker: docker}).Run(ctx, scancontainer.Request{
		Image: image, Args: args, Archive: bundle.Archive, TrustedCA: trustedCA, Network: network, Proxy: proxyURL, Tool: toolEnvironment,
		TrivyDBVolume: databaseVolume, TrivyDBInitialize: initializeDatabase,
		Memory: "2g", Tmpfs: "2g",
		Stdout: dockerexec.Capture{Mode: dockerexec.Limit, Bytes: scannerStdoutMaxBytes},
		Stderr: dockerexec.Capture{Mode: dockerexec.Tail, Bytes: scannerStderrTailBytes},
	})
	var limitErr *dockerexec.OutputLimitError
	if errors.As(err, &limitErr) {
		return nil, fmt.Errorf("docker run %s %s: report exceeded %d bytes", name, strings.Join(args, " "), scannerStdoutMaxBytes)
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("docker run %s %s: %w", name, strings.Join(args, " "), err)
	}
	return result.Stdout, nil
}

func (s Scanner) trivyCommand(
	ctx context.Context,
	bundle scaninput.Bundle,
	image string,
	egressConfig config.EgressConfig,
	maxAgeHours int,
	args ...string,
) ([]byte, error) {
	if s.Command != nil {
		var history []string
		var lastErr error
		for attempt := 1; attempt <= trivyDatabaseAttempts; attempt++ {
			output, err := s.command(ctx, bundle, image, egressConfig, "trivy", args...)
			if err == nil {
				return output, nil
			}
			if isScannerPlatformMismatch(err) {
				return nil, &ScannerPlatformError{}
			}
			lastErr = err
			kind := classifyDatabaseFailure(err)
			history = append(history, fmt.Sprintf("attempt %d: %s", attempt, kind))
			if kind != FailureTransientTransport {
				return nil, &DatabaseAcquisitionError{Kind: kind, Attempts: attempt, History: history, Err: err}
			}
			if attempt == trivyDatabaseAttempts {
				break
			}
			if err := s.waitForDatabaseRetry(ctx, time.Duration(attempt)*200*time.Millisecond); err != nil {
				return nil, &DatabaseAcquisitionError{
					Kind: FailureCancelled, Attempts: attempt,
					History: append(history, fmt.Sprintf("backoff %d: cancelled", attempt)), Err: err,
				}
			}
		}
		return nil, &DatabaseAcquisitionError{
			Kind: FailureTransientTransport, Attempts: trivyDatabaseAttempts,
			History: history, Err: lastErr,
		}
	}
	if s.database == nil {
		s.database = &databaseSession{}
	}
	cache, err := s.ensureTrivyDatabase(ctx, bundle, image, egressConfig, maxAgeHours)
	if err != nil {
		return nil, err
	}
	volume := cache.volume
	scanArgs := make([]string, 0, len(args)+1)
	if len(args) > 0 {
		scanArgs = append(scanArgs, args[0], "--skip-db-update")
		scanArgs = append(scanArgs, args[1:]...)
	} else {
		scanArgs = append(scanArgs, "--skip-db-update")
	}
	output, err := s.commandWithDatabase(
		ctx, bundle, image, egressConfig, volume, false,
		"trivy", scanArgs...,
	)
	if isScannerPlatformMismatch(err) {
		return nil, &ScannerPlatformError{}
	}
	if err != nil && isTrivyDatabaseRuntimeFailure(err) {
		s.recordDatabaseObservation(image, "failed", cache.updatedAt, 0)
		kind := classifyDatabaseFailure(err)
		invalidateErr := s.invalidateTrivyDatabase(trivyDatabaseVolume(image), volume)
		ageHours := int(s.now().Sub(cache.updatedAt) / time.Hour)
		if ageHours < 0 {
			ageHours = 0
		}
		return nil, &DatabaseAcquisitionError{
			Kind: kind, Attempts: 1, History: []string{"cached database use: " + string(kind)},
			CacheStatus: "invalid", DatabaseAgeHours: &ageHours, Err: errors.Join(err, invalidateErr),
		}
	}
	return output, err
}

func isTrivyDatabaseRuntimeFailure(err error) bool {
	_, _, detail := dockerexec.Classify(err)
	lower := strings.ToLower(detail)
	return strings.Contains(lower, "database") || strings.Contains(lower, "metadata.json") ||
		strings.Contains(lower, "trivy.db") || strings.Contains(lower, "sqlite")
}

func (s Scanner) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Scan checks dependency lock files with the selected local scanner and, for
// Docker workspaces, every exact digest referenced by docker_images.files. No
// scanner ignore flag is ever used: tracked policy is evaluated afterwards.
func (s Scanner) Scan(ctx context.Context, root string, ws config.Workspace, cfg config.Config) (report Report, resultErr error) {
	s.databaseObservations = make(map[string]DatabaseCacheObservation)
	defer func() { report.DatabaseCaches = s.databaseCacheObservations() }()
	if s.database == nil {
		s.database = &databaseSession{}
	}
	scanConfig := cfg.VulnScan
	if root == "" {
		return Report{}, errors.New("scan root is required")
	}
	policy, err := loadPolicy(ctx, ws.Path, scanConfig.PolicyFile, s.now(), !s.allowUntrackedInputs)
	if err != nil {
		return Report{}, err
	}

	findings, err := s.scanDependencies(ctx, root, ws, cfg)
	if err != nil {
		return Report{}, err
	}
	imageFindings, resolutions, skips, err := s.scanImages(ctx, root, ws, cfg)
	if err != nil {
		return Report{}, err
	}
	report = applyPolicy(append(findings, imageFindings...), policy)
	report.ImageResolutions = resolutions
	report.ImageSkips = skips
	return report, nil
}

// ScanImages checks configured immutable images without scanning repository
// dependencies. It lets the security gate retain image coverage when
// github-dependabot is selected as the dependency source.
func (s Scanner) ScanImages(ctx context.Context, root string, ws config.Workspace, cfg config.Config) (report Report, resultErr error) {
	s.databaseObservations = make(map[string]DatabaseCacheObservation)
	defer func() { report.DatabaseCaches = s.databaseCacheObservations() }()
	if s.database == nil {
		s.database = &databaseSession{}
	}
	if root == "" {
		return Report{}, errors.New("scan root is required")
	}
	policy, err := loadPolicy(ctx, ws.Path, cfg.VulnScan.PolicyFile, s.now(), !s.allowUntrackedInputs)
	if err != nil {
		return Report{}, err
	}
	findings, resolutions, skips, err := s.scanImages(ctx, root, ws, cfg)
	if err != nil {
		return Report{}, err
	}
	report = applyPolicy(findings, policy)
	report.ImageResolutions = resolutions
	report.ImageSkips = skips
	return report, nil
}

func (s Scanner) scanDependencies(ctx context.Context, root string, ws config.Workspace, cfg config.Config) ([]Finding, error) {
	scanConfig := cfg.VulnScan
	contract, err := scaninput.DependencyContract(ws)
	if err != nil {
		return nil, err
	}
	repositoryRoot := ws.Path
	if repositoryRoot == "" {
		repositoryRoot = root
	}
	bundle, err := scaninput.Build(ctx, root, repositoryRoot, scaninput.Options{RequireTracked: !s.allowUntrackedInputs}, contract)
	if err != nil {
		return nil, err
	}
	defer bundle.Destroy()
	switch scanConfig.DependencySource {
	case "trivy":
		if s.dependencyProgress != nil {
			s.dependencyProgress("trivy fs", 1, 1)
		}
		out, err := s.trivyCommand(ctx, bundle, scanConfig.Image, cfg.Update.Egress, scanConfig.DatabaseMaxAgeHours, "fs", "--scanners", "vuln", "--include-dev-deps", "--format", "json", "/project")
		if err != nil {
			return nil, fmt.Errorf("trivy filesystem scan: %w", err)
		}
		parsed, updated, _, err := parseTrivy(out)
		if err != nil {
			return nil, fmt.Errorf("trivy filesystem scan: %w", err)
		}
		if err := checkDatabaseAge(freshDatabaseTimestamp(updated, s.now()), scanConfig.DatabaseMaxAgeHours, s.now()); err != nil {
			return nil, fmt.Errorf("trivy filesystem scan: %w", err)
		}
		return parsed, nil
	case "osv-scanner":
		if s.dependencyProgress != nil {
			s.dependencyProgress("osv-scanner", 1, 1)
		}
		out, err := s.command(ctx, bundle, scanConfig.Image, cfg.Update.Egress, "osv-scanner", "--format", "json", "--lockfile", "/project")
		if err != nil {
			return nil, fmt.Errorf("osv-scanner filesystem scan: %w", err)
		}
		parsed, updated, err := parseOSV(out)
		if err != nil {
			return nil, fmt.Errorf("osv-scanner filesystem scan: %w", err)
		}
		if err := checkDatabaseAge(updated, scanConfig.DatabaseMaxAgeHours, s.now()); err != nil {
			return nil, fmt.Errorf("osv-scanner filesystem scan: %w", err)
		}
		return parsed, nil
	default:
		return nil, fmt.Errorf("unsupported local dependency scanner %q", scanConfig.DependencySource)
	}
}

func (s Scanner) scanImages(ctx context.Context, root string, ws config.Workspace, cfg config.Config) ([]Finding, []ImageResolution, []ImageSkip, error) {
	scanConfig := cfg.VulnScan
	if !scanConfig.ImageScan.Enabled || ws.DockerImages == nil {
		return nil, nil, nil, nil
	}
	if scanConfig.ImageScan.Tool != "trivy" {
		return nil, nil, nil, fmt.Errorf("unsupported image scanner %q", scanConfig.ImageScan.Tool)
	}
	repositoryRoot := ws.Path
	if repositoryRoot == "" {
		repositoryRoot = root
	}
	if s.imageProgress != nil {
		s.imageProgress("Preparing scan input", 0, 0)
	}
	bundle, err := scaninput.Build(ctx, root, repositoryRoot, scaninput.Options{RequireTracked: !s.allowUntrackedInputs}, scaninput.DockerContract(ws))
	if err != nil {
		return nil, nil, nil, err
	}
	defer bundle.Destroy()
	intents, err := collectImageIntents(bundle, ws.DockerImages.Files, ws.DockerImages.RuntimeImages)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(intents) == 0 {
		return nil, nil, []ImageSkip{{
			Reason: "no image reference was found in the configured Dockerfile(s) or compose file(s)",
		}}, nil
	}
	var findings []Finding
	var resolutions []ImageResolution
	var skips []ImageSkip
	platforms := imagePlatforms(ws, scanConfig)
	total := len(intents) * len(platforms)
	step := 0
	for _, intent := range intents {
		// Keep image analysis state ephemeral and inside the scanner's memory
		// limit; only the verified vulnerability database is persistent.
		args := []string{"image", "--scanners", "vuln", "--pkg-types", "os", "--cache-backend", "memory", "--format", "json"}
		if scanConfig.ImageScan.VEX == "auto" {
			args = append(args, "--vex", "repo")
		}
		for _, platform := range platforms {
			step++
			if s.imageProgress != nil {
				s.imageProgress(intent.Reference+" ("+platform+")", step, total)
			}
			imageArgs := append(append([]string{}, args...), "--image-src", "remote", "--platform", platform, trivyRegistryReference(intent.Reference))
			out, cmdErr := s.trivyCommand(ctx, bundle, scanConfig.ImageScan.Image, cfg.Update.Egress, scanConfig.DatabaseMaxAgeHours, imageArgs...)
			if cmdErr != nil {
				if s.imageFailure != nil {
					s.imageFailure(cmdErr)
				}
				if intent.Tier == TierExactDigest {
					return nil, nil, nil, fmt.Errorf("trivy image scan %s (%s): %w", intent.Reference, platform, cmdErr)
				}
				skips = append(skips, ImageSkip{
					Reference: intent.Reference,
					Reason:    fmt.Sprintf("could not resolve %s for platform %s: %v", intent.Reference, platform, cmdErr),
				})
				continue
			}
			parsed, updated, metadata, parseErr := parseTrivy(out)
			if parseErr != nil {
				return nil, nil, nil, fmt.Errorf("trivy image scan %s: %w", intent.Reference, parseErr)
			}
			if ageErr := checkDatabaseAge(freshDatabaseTimestamp(updated, s.now()), scanConfig.DatabaseMaxAgeHours, s.now()); ageErr != nil {
				return nil, nil, nil, fmt.Errorf("trivy image scan %s: %w", intent.Reference, ageErr)
			}
			for index := range parsed {
				parsed[index].Kind = "image"
				parsed[index].Image = intent.Reference
			}
			findings = append(findings, parsed...)
			digest, ok := extractRepoDigest(metadata.RepoDigests)
			if !ok {
				digest = intent.Reference
			}
			resolutions = append(resolutions, ImageResolution{
				Reference: intent.Reference, ResolvedDigest: digest, Platform: platform, Tier: intent.Tier,
				Dockerfile: intent.Dockerfile, OSPackagesInstalled: intent.OSPackagesInstalled, ResolvedAt: s.now(),
			})
		}
	}
	return findings, resolutions, skips, nil
}

func imagePlatforms(ws config.Workspace, cfg config.VulnScanConfig) []string {
	if len(ws.DockerImages.Platforms) > 0 {
		return ws.DockerImages.Platforms
	}
	if len(cfg.ImageScan.Platforms) > 0 {
		return cfg.ImageScan.Platforms
	}
	return []string{"linux/amd64"}
}

// trivyRegistryReference directs Docker Hub aliases to its allowlisted
// registry endpoint. The finding/resolution retains the project's reference.
// No new registry authority is granted by this transport-only normalization.
func trivyRegistryReference(reference string) string {
	parts := strings.SplitN(reference, "/", 2)
	name := reference
	if len(parts) == 2 {
		switch parts[0] {
		case "docker.io", "index.docker.io", "registry-1.docker.io":
			name = parts[1]
		default:
			if strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost" {
				return reference
			}
		}
	}
	if !strings.Contains(name, "/") {
		name = "library/" + name
	}
	return "registry-1.docker.io/" + name
}

var (
	// fromReference captures a Dockerfile "FROM <ref>" base image and, if
	// present, its "AS <name>" build-stage alias. A later FROM referencing
	// that alias points at an internal build stage, not an external image.
	fromReference  = regexp.MustCompile(`(?im)^\s*FROM(?:\s+--[^\s]+)*\s+(\S+)(?:\s+[Aa][Ss]\s+(\S+))?`)
	imageReference = regexp.MustCompile(`(?im)^\s*image:\s*([^\s#]+)`)
	exactDigest    = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	// osPackageInstallPattern statically detects a Dockerfile RUN line that
	// installs OS packages, which weakens a base image's claim to represent
	// the built artifact's OS package surface (tier-3 honesty downgrade).
	osPackageInstallPattern = regexp.MustCompile(`(?im)^\s*RUN\s.*\b(?:apk\s+add|apt(?:-get)?\s+install|yum\s+install|dnf\s+install|microdnf\s+install)\b`)
)

// imageIntent is one image reference collected as scan input, tagged with
// the resolution-ladder tier its scan result may claim.
type imageIntent struct {
	Reference           string
	Tier                ImageTier
	Dockerfile          string
	OSPackagesInstalled bool
}

// collectImageIntents gathers every image reference declared across the
// configured Docker inputs as scan-time intent. An exact digest is scanned
// as-is (tier 1); an explicit compose "image:" or a configured
// docker_images.runtime_images entry is the strongest tag claim (tier 2); a
// Dockerfile "FROM <tag>" is only a base-image proxy (tier 3). It never
// errors on an unpinned reference: resolution and any unresolvable skip
// happen later, per image, during the scan itself.
func collectImageIntents(bundle scaninput.Bundle, files, runtimeImages []string) ([]imageIntent, error) {
	intents := make(map[string]imageIntent)
	add := func(reference string, tier ImageTier, dockerfile string, osPackagesInstalled bool) {
		if exactDigest.MatchString(reference) {
			tier = TierExactDigest
		}
		if existing, ok := intents[reference]; ok && existing.Tier <= tier {
			return
		}
		intents[reference] = imageIntent{Reference: reference, Tier: tier, Dockerfile: dockerfile, OSPackagesInstalled: osPackagesInstalled}
	}
	for _, rel := range files {
		data, ok := bundle.Content(rel)
		if !ok {
			return nil, fmt.Errorf("validated image scan input %s is unavailable", rel)
		}
		content := string(data)
		for _, match := range imageReference.FindAllStringSubmatch(content, -1) {
			add(match[1], TierExplicitTag, "", false)
		}
		osPackagesInstalled := osPackageInstallPattern.MatchString(content)
		stageNames := make(map[string]bool)
		for _, match := range fromReference.FindAllStringSubmatch(content, -1) {
			reference := match[1]
			if !stageNames[strings.ToLower(reference)] && !strings.EqualFold(reference, "scratch") {
				add(reference, TierBaseImageTag, rel, osPackagesInstalled)
			}
			if len(match) > 2 && match[2] != "" {
				stageNames[strings.ToLower(match[2])] = true
			}
		}
	}
	for _, image := range runtimeImages {
		add(image, TierExplicitTag, "", false)
	}
	result := make([]imageIntent, 0, len(intents))
	for _, intent := range intents {
		result = append(result, intent)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Reference < result[j].Reference })
	return result, nil
}

// extractRepoDigest reads the resolved manifest digest Trivy reports for the
// image it just scanned (populated even when Trivy was given a tag, since
// resolving that tag to a manifest digest is required to pull it). This
// reuses Trivy's own registry resolution rather than adding a separate
// resolution call over a new path.
func extractRepoDigest(repoDigests []string) (string, bool) {
	for _, repoDigest := range repoDigests {
		if index := strings.LastIndex(repoDigest, "@sha256:"); index >= 0 {
			return repoDigest[index+1:], true
		}
	}
	return "", false
}

// trivyMetadata carries the subset of Trivy's image scan Metadata needed to
// record what was actually scanned; it is empty for filesystem scans.
type trivyMetadata struct {
	RepoDigests []string
}

type trivyDocument struct {
	Metadata struct {
		DBUpdatedAt string `json:"DBUpdatedAt"`
		UpdatedAt   string `json:"UpdatedAt"`
		Database    struct {
			UpdatedAt string `json:"UpdatedAt"`
		} `json:"Database"`
		RepoDigests []string `json:"RepoDigests"`
	} `json:"Metadata"`
	Results []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			ID               string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

func parseTrivy(data []byte) ([]Finding, time.Time, trivyMetadata, error) {
	var doc trivyDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, time.Time{}, trivyMetadata{}, fmt.Errorf("parse JSON: %w", err)
	}
	var updated time.Time
	if value := firstNonEmpty(doc.Metadata.DBUpdatedAt, doc.Metadata.Database.UpdatedAt, doc.Metadata.UpdatedAt); value != "" {
		var err error
		updated, err = parseTimestamp(value)
		if err != nil {
			return nil, time.Time{}, trivyMetadata{}, fmt.Errorf("scanner database timestamp: %w", err)
		}
	}
	var findings []Finding
	for _, result := range doc.Results {
		for _, vuln := range result.Vulnerabilities {
			if vuln.ID == "" || vuln.PkgName == "" || vuln.InstalledVersion == "" || vuln.Severity == "" {
				return nil, time.Time{}, trivyMetadata{}, errors.New("scanner returned an incomplete vulnerability finding")
			}
			findings = append(findings, Finding{ID: vuln.ID, Package: vuln.PkgName, InstalledVersion: vuln.InstalledVersion, FixedVersion: vuln.FixedVersion, Severity: strings.ToUpper(vuln.Severity), Target: result.Target, Source: "trivy"})
		}
	}
	return normalize(findings), updated, trivyMetadata{RepoDigests: doc.Metadata.RepoDigests}, nil
}

// freshDatabaseTimestamp accepts current Trivy reports that omit DB metadata.
// dockerRunArgs always provides an empty tmpfs cache, so a successful scan has
// necessarily fetched its database during this invocation.
func freshDatabaseTimestamp(updated, now time.Time) time.Time {
	if updated.IsZero() {
		return now
	}
	return updated
}

// OSV's output schema deliberately carries no scanner-cache timestamp in
// many versions. It may expose DatabaseUpdatedAt in wrapper tooling; when it
// does not, parseOSV rejects the output rather than guessing freshness.
func parseOSV(data []byte) ([]Finding, time.Time, error) {
	var doc struct {
		DatabaseUpdatedAt string `json:"database_updated_at"`
		Results           []struct {
			Source struct {
				Path string `json:"path"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name      string `json:"name"`
					Version   string `json:"version"`
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID               string   `json:"id"`
					Aliases          []string `json:"aliases"`
					DatabaseSpecific struct {
						Severity string `json:"severity"`
					} `json:"database_specific"`
					Affected []struct {
						Package struct {
							Name      string `json:"name"`
							Ecosystem string `json:"ecosystem"`
						} `json:"package"`
						Ranges []struct {
							Events []struct {
								Fixed string `json:"fixed"`
							} `json:"events"`
						} `json:"ranges"`
					} `json:"affected"`
				} `json:"vulnerabilities"`
				Groups []struct {
					IDs      []string `json:"ids"`
					Packages []struct {
						Version string `json:"version"`
					} `json:"packages"`
				} `json:"groups"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, time.Time{}, fmt.Errorf("parse JSON: %w", err)
	}
	updated, err := parseTimestamp(doc.DatabaseUpdatedAt)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("scanner database timestamp: %w", err)
	}
	var findings []Finding
	for _, result := range doc.Results {
		for _, pkg := range result.Packages {
			for _, vulnerability := range pkg.Vulnerabilities {
				if vulnerability.ID == "" || pkg.Package.Name == "" || pkg.Package.Version == "" {
					return nil, time.Time{}, errors.New("scanner returned an incomplete vulnerability finding")
				}
				fixed := []string{}
				for _, affected := range vulnerability.Affected {
					if affected.Package.Name != pkg.Package.Name || affected.Package.Ecosystem != pkg.Package.Ecosystem {
						continue
					}
					for _, affectedRange := range affected.Ranges {
						for _, event := range affectedRange.Events {
							if event.Fixed != "" {
								fixed = append(fixed, event.Fixed)
							}
						}
					}
				}
				findings = append(findings, Finding{ID: vulnerability.ID, Package: pkg.Package.Name, InstalledVersion: pkg.Package.Version,
					FixedVersion: strings.Join(fixed, ","), Severity: strings.ToUpper(NormalizeSeverity(vulnerability.DatabaseSpecific.Severity)),
					Target: result.Source.Path, Source: "osv-scanner", Aliases: vulnerability.Aliases, Ecosystem: pkg.Package.Ecosystem})
			}
			if len(pkg.Vulnerabilities) > 0 {
				continue
			}
			for _, group := range pkg.Groups {
				for _, id := range group.IDs {
					for _, affected := range group.Packages {
						if id == "" || pkg.Package.Name == "" || affected.Version == "" {
							return nil, time.Time{}, errors.New("scanner returned an incomplete vulnerability finding")
						}
						findings = append(findings, Finding{ID: id, Package: pkg.Package.Name, InstalledVersion: affected.Version, Severity: "UNKNOWN", Target: result.Source.Path, Source: "osv-scanner"})
					}
				}
			}
		}
	}
	return normalize(findings), updated, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func parseTimestamp(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, errors.New("missing database timestamp")
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse %q: %w", value, err)
	}
	return parsed, nil
}

func checkDatabaseAge(updated time.Time, maxHours int, now time.Time) error {
	if updated.After(now.Add(5 * time.Minute)) {
		return errors.New("database timestamp is in the future")
	}
	if now.Sub(updated) > time.Duration(maxHours)*time.Hour {
		return fmt.Errorf("database is older than %d hours", maxHours)
	}
	return nil
}

type policyFile struct {
	Exceptions []policyException `yaml:"exceptions"`
}

type policyException struct {
	ID      string `yaml:"id"`
	Package string `yaml:"package"`
	Reason  string `yaml:"reason"`
	Owner   string `yaml:"owner"`
	Expires string `yaml:"expires"`
}

func loadPolicy(ctx context.Context, projectRoot, rel string, now time.Time, requireTracked bool) (policyFile, error) {
	if rel == "" {
		return policyFile{}, nil
	}
	bundle, err := scaninput.Build(ctx, projectRoot, projectRoot, scaninput.Options{RequireTracked: requireTracked}, scaninput.PolicyContract(rel))
	if err != nil {
		return policyFile{}, fmt.Errorf("validate vulnerability policy input: %w", err)
	}
	defer bundle.Destroy()
	data, ok := bundle.Content(rel)
	if !ok {
		return policyFile{}, errors.New("validated vulnerability policy input is unavailable")
	}
	var policy policyFile
	if err := yaml.Unmarshal(data, &policy); err != nil {
		return policyFile{}, fmt.Errorf("parse vulnerability policy: %w", err)
	}
	for _, exception := range policy.Exceptions {
		if exception.ID == "" || exception.Package == "" || exception.Reason == "" || exception.Owner == "" || exception.Expires == "" {
			return policyFile{}, errors.New("every vulnerability exception needs id, package, reason, owner, and expires")
		}
		expires, err := time.Parse("2006-01-02", exception.Expires)
		if err != nil || !expires.After(now) {
			return policyFile{}, fmt.Errorf("vulnerability exception %s/%s is expired or invalid", exception.ID, exception.Package)
		}
	}
	return policy, nil
}

func applyPolicy(findings []Finding, policy policyFile) Report {
	var report Report
	for _, finding := range findings {
		suppressed := false
		for _, exception := range policy.Exceptions {
			if exception.ID == finding.ID && exception.Package == finding.Package {
				suppressed = true
				break
			}
		}
		if suppressed {
			report.Suppressed = append(report.Suppressed, finding)
		} else {
			report.Findings = append(report.Findings, finding)
		}
	}
	return report
}

func normalize(findings []Finding) []Finding {
	seen := make(map[string]Finding)
	for _, finding := range findings {
		seen[finding.Key()] = finding
	}
	result := make([]Finding, 0, len(seen))
	for _, finding := range seen {
		result = append(result, finding)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Key() < result[j].Key() })
	return result
}
