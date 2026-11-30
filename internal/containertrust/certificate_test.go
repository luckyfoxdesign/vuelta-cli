package containertrust

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/luckyfoxdesign/vuelta/internal/testfixture"
)

func TestPublicCAAdmissionArchiveAndTemporaryCleanup(t *testing.T) {
	data := testfixture.PublicCA(t)
	name := filepath.Join(t.TempDir(), "operator-ca.crt")
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(name)
	if err != nil || !bytes.Equal(loaded, data) {
		t.Fatalf("public CA load failed: %v", err)
	}
	archive, err := Archive(loaded)
	if err != nil {
		t.Fatal(err)
	}
	r := tar.NewReader(bytes.NewReader(archive))
	for _, expected := range []string{"vuelta-trust/", "vuelta-trust/ca.crt"} {
		header, err := r.Next()
		if err != nil || header.Name != expected || header.Uid != 0 || header.Gid != 0 {
			t.Fatalf("invalid machine-only CA archive: %v", err)
		}
		if header.Typeflag == tar.TypeReg {
			body, err := io.ReadAll(r)
			if err != nil || header.Mode != 0o444 || !bytes.Equal(body, data) {
				t.Fatalf("invalid read-only CA entry: %v", err)
			}
		}
	}
	if _, err := r.Next(); err != io.EOF {
		t.Fatalf("unexpected extra archive entry: %v", err)
	}
	temporary, cleanup, err := Temporary(data)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(temporary)
	if err != nil || info.Mode().Perm() != 0o444 {
		t.Fatalf("temporary certificate is not read-only: %v", err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(temporary)); !os.IsNotExist(err) {
		t.Fatal("temporary CA directory was retained")
	}
	if got, err := Load(""); err != nil || len(got) != 0 {
		t.Fatal("unset CA changed the default behavior")
	}
}

func TestRejectPrivateMalformedOversizedAndSymlinkCA(t *testing.T) {
	for _, name := range []string{"relative.crt", "/tmp/operator.pem", "/tmp/../operator.crt", "/root/.ssh/operator.crt", "/tmp/credentials/operator.crt"} {
		if _, err := Load(name); err == nil {
			t.Fatalf("unsafe path accepted: %s", name)
		}
	}
	data := testfixture.PublicCA(t)
	for _, invalid := range [][]byte{
		nil, []byte("fixture invalid certificate"), bytes.Repeat([]byte("x"), maxCertificateBytes+1),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("fixture-not-a-key")}),
		append(append([]byte(nil), data...), []byte("fixture trailing data")...),
	} {
		if err := Validate(invalid); err == nil {
			t.Fatal("non-certificate data accepted")
		}
	}
	dir := t.TempDir()
	name := filepath.Join(dir, "operator.crt")
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.crt")
	if err := os.Symlink(name, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); err == nil {
		t.Fatal("symlink CA accepted")
	}
	parentLink := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(dir, parentLink); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(parentLink, "operator.crt")); err == nil {
		t.Fatal("symlink CA parent accepted")
	}
	if err := os.Chmod(name, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(name); err == nil {
		t.Fatal("writable-by-others CA accepted")
	}
}

func TestExplicitCAEnablesTLSWithoutSkippingVerification(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	defer server.Close()
	pool := x509.NewCertPool()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}, Timeout: time.Second}
	if response, err := client.Get(server.URL); err == nil {
		_ = response.Body.Close()
		t.Fatal("untrusted TLS unexpectedly succeeded")
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := Validate(data); err != nil || !pool.AppendCertsFromPEM(data) {
		t.Fatalf("public CA was not admitted: %v", err)
	}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusNoContent {
		t.Fatal("trusted TLS request did not reach the endpoint")
	}
}

func TestTemporaryCAPermissionsDoNotDependOnOperatorUmask(t *testing.T) {
	if os.Getenv("VUELTA_CA_PERMISSION_CHILD") == "1" {
		name, cleanup, err := Temporary(testfixture.PublicCA(t))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cleanup() }()
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != 0o444 {
			t.Fatalf("non-root container cannot read public CA under restrictive umask: %v", err)
		}
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("POSIX umask does not apply")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/bin/sh", "-c", "umask 077; exec \"$1\" -test.run '^TestTemporaryCAPermissionsDoNotDependOnOperatorUmask$'", "ca-test", executable)
	command.Env = []string{"VUELTA_CA_PERMISSION_CHILD=1", "TMPDIR=" + t.TempDir()}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("restrictive umask child failed: %v\n%s", err, output)
	}
}
