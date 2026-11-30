package updater

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyfoxdesign/vuelta/internal/config"
	"github.com/luckyfoxdesign/vuelta/internal/containertrust"
	"github.com/luckyfoxdesign/vuelta/internal/dockerexec"
	"github.com/luckyfoxdesign/vuelta/internal/scaninput"
	"github.com/luckyfoxdesign/vuelta/internal/testfixture"
)

type trustDocker struct {
	check func(dockerexec.Request)
}

func (trustDocker) Path() (string, error) { return "/usr/bin/docker", nil }
func (d trustDocker) Run(_ context.Context, request dockerexec.Request) (dockerexec.Result, error) {
	d.check(request)
	return dockerexec.Result{}, nil
}

func TestMutableRunnerGetsOnlyReadOnlyPublicCAFileAndKeepsHardening(t *testing.T) {
	name, cleanup, err := containertrust.Temporary(testfixture.PublicCA(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Error(err)
		}
	}()
	called := false
	docker := trustDocker{check: func(request dockerexec.Request) {
		called = true
		args := strings.Join(request.Args, " ")
		for _, expected := range []string{
			"type=bind,src=" + name + ",dst=" + containertrust.CertificatePath + ",readonly",
			containertrust.DirectoryEnvironment, containertrust.NodeEnvironment,
			"--read-only", "--cap-drop ALL", "--user 10001:10001", "--platform linux/amd64",
		} {
			if !strings.Contains(args, expected) {
				t.Fatalf("required trust/isolation option missing: %s", expected)
			}
		}
		if _, err := os.Stat(name); err != nil {
			t.Fatal("public CA disappeared before the container ran")
		}
		if strings.Contains(args, "--privileged") || strings.Contains(args, "--network host") || strings.Contains(args, "INSECURE") {
			t.Fatal("public CA weakened update isolation")
		}
	}}
	_, err = runDockerWithTrustProfile(context.Background(), docker, "node@sha256:"+strings.Repeat("a", 64),
		[]string{"npm", "ci", "--ignore-scripts"}, "/sandbox/project", "vuelta-update-egress", "http://vuelta-egress-proxy:3128", "10001:10001", "linux/amd64", name)
	if err != nil || !called {
		t.Fatalf("trusted runner failed: %v", err)
	}
}

func TestInvalidMachineCAFailsBeforeEitherRunnerTouchesDocker(t *testing.T) {
	name := filepath.Join(t.TempDir(), "operator-ca.crt")
	if err := os.WriteFile(name, []byte("fixture not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.EgressConfig{CACertificateFile: name}
	docker := trustDocker{check: func(dockerexec.Request) { t.Fatal("invalid CA reached Docker") }}
	if _, err := NewDockerRunnerWith(docker, cfg)(context.Background(), "node", nil, t.TempDir()); err == nil {
		t.Fatal("mutable runner accepted invalid CA")
	}
	if _, err := NewReadOnlyDockerRunnerWith(docker, cfg)(context.Background(), "node", nil, scaninput.Bundle{}, ""); err == nil {
		t.Fatal("discovery runner accepted invalid CA")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewDockerRunnerWith(docker, cfg)(ctx, "node", nil, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled runner inspected trust authority")
	}
}
