package config

import (
	"strings"
	"testing"
)

func TestEgressMachineCAPathIsExplicitAndRestricted(t *testing.T) {
	cfg := EgressConfig{Network: "scanner", ProxyContainer: "proxy", ProxyURL: "http://proxy:3128"}
	for _, path := range []string{"", "/usr/local/share/ca-certificates/operator.crt"} {
		cfg.CACertificateFile = path
		if errors := validateEgress(cfg); len(errors) != 0 {
			t.Fatalf("valid machine CA policy rejected: %v", errors)
		}
	}
	for _, path := range []string{"relative.crt", "/root/.ssh/operator.crt", "/tmp/operator.pem"} {
		cfg.CACertificateFile = path
		if errors := validateEgress(cfg); len(errors) == 0 {
			t.Fatal("unsafe machine CA path accepted")
		}
	}
}

func TestProjectCannotGrantCertificateAuthority(t *testing.T) {
	data := []byte("schema_version: 1\nupdate:\n  egress:\n    ca_certificate_file: /usr/local/share/ca-certificates/operator.crt\nworkspace:\n  path: .\n")
	_, err := ParseProject(data, "/project/.vuelta.yaml")
	if err == nil || !strings.Contains(err.Error(), "field update not found") {
		t.Fatalf("project CA authority was not rejected by the schema: %v", err)
	}
}
