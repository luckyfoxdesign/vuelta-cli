package scancontainer

import (
	"archive/tar"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/luckyfoxdesign/vuelta/internal/containertrust"
	"github.com/luckyfoxdesign/vuelta/internal/testfixture"
)

func TestMachineCAUsesSeparateStoppedLoaderLayerWithoutHostMount(t *testing.T) {
	request := validRequest(t)
	request.TrustedCA = testfixture.PublicCA(t)
	docker := &fakeDocker{}
	runner := Runner{Docker: docker, NewName: func() (string, error) { return "vuelta-scan-ca-test", nil }}
	if _, err := runner.Run(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	copies, trustCopies := 0, 0
	for _, command := range docker.requests {
		joined := strings.Join(command.Args, " ")
		if strings.Contains(joined, "type=bind") || strings.Contains(joined, "--privileged") || strings.Contains(joined, "--network host") {
			t.Fatal("machine CA changed scanner isolation")
		}
		if command.Args[0] == "create" && command.Args[2] == "vuelta-scan-ca-test" {
			if !strings.Contains(joined, containertrust.DirectoryEnvironment) || !strings.Contains(joined, containertrust.NodeEnvironment) ||
				!strings.Contains(joined, "--read-only") || !strings.Contains(joined, "--cap-drop ALL") {
				t.Fatal("machine CA trust or hardening missing from final container")
			}
		}
		if command.Args[0] == "cp" {
			copies++
			r := tar.NewReader(command.Stdin)
			for {
				header, err := r.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				if header.Name == "vuelta-trust/ca.crt" {
					trustCopies++
				}
			}
		}
	}
	if copies != 2 || trustCopies != 1 {
		t.Fatal("public trust was not separate from repository input")
	}
}

func TestInvalidMachineCATouchesNoDockerResources(t *testing.T) {
	request := validRequest(t)
	request.TrustedCA = []byte("fixture invalid certificate")
	docker := &fakeDocker{}
	if _, err := (Runner{Docker: docker}).Run(context.Background(), request); err == nil || len(docker.requests) != 0 {
		t.Fatal("invalid CA reached the Docker boundary")
	}
}
