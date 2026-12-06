package dockerexec

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// buildxPluginName is the Docker CLI plugin file name for BuildKit's buildx.
const buildxPluginName = "docker-buildx"

// pluginLayout lists where an approved buildx plugin may come from. A nil
// layout in Options selects the compiled-in default for the running OS.
type pluginLayout struct {
	// SystemDirs mirrors the Docker CLI's own built-in plugin search path. A
	// buildx found there is already visible under the isolated config, so
	// Vuelta exposes nothing extra.
	SystemDirs []string
	// BuildxCandidates are exact absolute plugin paths checked in order when
	// no system plugin exists. The user's ~/.docker is never searched.
	BuildxCandidates []string
}

// dockerSystemPluginDirs is the Docker CLI's built-in Unix plugin search path.
var dockerSystemPluginDirs = []string{
	"/usr/local/lib/docker/cli-plugins",
	"/usr/local/libexec/docker/cli-plugins",
	"/usr/lib/docker/cli-plugins",
	"/usr/libexec/docker/cli-plugins",
}

// defaultPluginLayout returns the compiled-in plugin layout. Only macOS gets
// extra candidates: OrbStack and Docker Desktop install buildx per user under
// ~/.docker/cli-plugins, which the isolated DOCKER_CONFIG deliberately hides,
// while the plugin binary itself lives in the application bundle.
func defaultPluginLayout(goos string) pluginLayout {
	layout := pluginLayout{SystemDirs: dockerSystemPluginDirs}
	if goos == "darwin" {
		layout.BuildxCandidates = []string{
			"/Applications/OrbStack.app/Contents/MacOS/xbin/docker-buildx",
			"/Applications/Docker.app/Contents/Resources/cli-plugins/docker-buildx",
			"/opt/homebrew/lib/docker/cli-plugins/docker-buildx",
		}
	}
	return layout
}

// verifiedExecutable is a symlink-resolved executable together with the file
// identity that passed verification.
type verifiedExecutable struct {
	path string
	info os.FileInfo
}

// verifyExecutable resolves path to an absolute regular file that is
// executable, not writable by group or other, and owned by root or the
// current user. label names the file in errors.
func verifyExecutable(path, label string) (verifiedExecutable, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return verifiedExecutable{}, fmt.Errorf("resolve %s absolute path: %w", label, err)
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return verifiedExecutable{}, fmt.Errorf("resolve %s symlinks: %w", label, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return verifiedExecutable{}, fmt.Errorf("inspect %s: %w", label, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return verifiedExecutable{}, errors.New(label + " is not an executable regular file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return verifiedExecutable{}, errors.New(label + " is writable by group or other")
	}
	if err := validateOwner(info, label); err != nil {
		return verifiedExecutable{}, err
	}
	return verifiedExecutable{path: path, info: info}, nil
}

// recheck narrows the window between verification and execution: the file
// must still be the same inode with the same mode, size, and modification time.
func (v verifiedExecutable) recheck(label string) error {
	info, err := os.Stat(v.path)
	if err != nil {
		return fmt.Errorf("re-inspect %s: %w", label, err)
	}
	if !os.SameFile(v.info, info) || info.Mode() != v.info.Mode() ||
		info.Size() != v.info.Size() || !info.ModTime().Equal(v.info.ModTime()) {
		return errors.New(label + " changed after verification")
	}
	return nil
}

const buildxLabel = "approved Docker buildx plugin"

// resolveBuildxPlugin returns the buildx plugin Vuelta should expose, or a
// zero value when none is needed (a system plugin is present) or none passes
// verification. Missing or unsafe candidates are skipped; callers that need
// BuildKit detect its absence through the CLI and report it there.
func resolveBuildxPlugin(layout pluginLayout) verifiedExecutable {
	for _, dir := range layout.SystemDirs {
		if _, err := os.Lstat(filepath.Join(dir, buildxPluginName)); err == nil {
			return verifiedExecutable{}
		}
	}
	for _, candidate := range layout.BuildxCandidates {
		if !filepath.IsAbs(candidate) || filepath.Base(candidate) != buildxPluginName {
			continue
		}
		plugin, err := verifyExecutable(candidate, buildxLabel)
		if err == nil {
			return plugin
		}
	}
	return verifiedExecutable{}
}

// exposeBuildxPlugin makes the isolated config's cli-plugins directory hold
// exactly one entry: a symlink named docker-buildx to the verified plugin, or
// nothing when target is empty. The Docker CLI starts plugins through their
// cli-plugins entry, so a multi-call target still sees the docker-buildx name.
func exposeBuildxPlugin(configDir, target string) error {
	dir := filepath.Join(configDir, "cli-plugins")
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("create isolated Docker plugin directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("inspect isolated Docker plugin directory: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return errors.New("isolated Docker plugin directory must be a 0700 directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read isolated Docker plugin directory: %w", err)
	}
	for _, entry := range entries {
		if entry.Name() != buildxPluginName {
			return errors.New("isolated Docker plugin directory contains unexpected entries")
		}
	}
	link := filepath.Join(dir, buildxPluginName)
	if err := os.Remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("reset isolated Docker buildx plugin: %w", err)
	}
	if target == "" {
		return nil
	}
	if err := os.Symlink(target, link); err != nil {
		return fmt.Errorf("expose approved Docker buildx plugin: %w", err)
	}
	return nil
}
