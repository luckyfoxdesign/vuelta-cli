// Package containertrust admits one explicit machine-owned public CA bundle.
// Project data and ambient proxy configuration never select this authority.
package containertrust

import (
	"archive/tar"
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxCertificateBytes = 1 << 20
	// CertificatePath is outside the repository input tree in each container.
	CertificatePath = "/vuelta-trust/ca.crt"
	// DirectoryEnvironment retains Linux system roots and adds the explicit CA.
	DirectoryEnvironment = "SSL_CERT_DIR=/etc/ssl/certs:/etc/pki/tls/certs:/vuelta-trust"
	// NodeEnvironment adds the CA without replacing Node's built-in trust roots.
	NodeEnvironment = "NODE_EXTRA_CA_CERTS=" + CertificatePath
)

// ValidatePath rejects implicit, secret-shaped or non-certificate selections.
func ValidatePath(name string) error {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name || filepath.Ext(name) != ".crt" || strings.ContainsAny(name, "\x00\r\n") {
		return errors.New("machine CA requires an absolute clean .crt path")
	}
	for _, part := range strings.Split(filepath.ToSlash(name), "/") {
		part = strings.ToLower(part)
		if strings.HasPrefix(part, ".env") || strings.HasPrefix(part, "id_rsa") || strings.HasPrefix(part, "id_ed25519") ||
			part == ".ssh" || part == ".aws" || part == ".kube" || part == ".gnupg" || part == ".codex" ||
			part == ".npmrc" || part == ".netrc" || strings.Contains(part, "credential") || strings.Contains(part, "secret") ||
			strings.Contains(part, "password") || strings.Contains(part, "token") {
			return errors.New("machine CA path is private or credential-shaped")
		}
	}
	return nil
}

// Load reads only the explicitly configured regular public certificate file.
// Errors never contain certificate bytes or filesystem diagnostics.
func Load(name string) ([]byte, error) {
	if name == "" {
		return nil, nil
	}
	if err := ValidatePath(name); err != nil {
		return nil, err
	}
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxCertificateBytes || info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("machine CA must be a bounded regular file without group/world write access")
	}
	for parent := filepath.Dir(name); ; parent = filepath.Dir(parent) {
		entry, err := os.Lstat(parent)
		if err != nil || !entry.IsDir() || entry.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("machine CA parents must be real directories")
		}
		if parent == filepath.Dir(parent) {
			break
		}
	}
	file, err := os.Open(name)
	if err != nil {
		return nil, errors.New("machine CA cannot be opened")
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("machine CA changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxCertificateBytes+1))
	if err != nil {
		return nil, errors.New("machine CA cannot be read")
	}
	if err := Validate(data); err != nil {
		return nil, err
	}
	return data, nil
}

// Validate admits only bounded PEM public CA certificates, never private keys.
func Validate(data []byte) error {
	if len(data) == 0 || len(data) > maxCertificateBytes {
		return errors.New("machine CA bundle size is invalid")
	}
	remaining := bytes.TrimSpace(data)
	count := 0
	for len(remaining) > 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return errors.New("machine CA bundle must contain only public CA certificates")
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return errors.New("machine CA certificate encoding is invalid")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !certificate.IsCA || !certificate.BasicConstraintsValid {
			return errors.New("machine CA bundle contains a non-CA or invalid certificate")
		}
		count++
		remaining = bytes.TrimSpace(rest)
	}
	if count == 0 {
		return errors.New("machine CA bundle is empty")
	}
	return nil
}

// Archive makes a separate, root-owned read-only layer outside /project.
func Archive(data []byte) ([]byte, error) {
	if err := Validate(data); err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	w := tar.NewWriter(&buffer)
	if err := w.WriteHeader(&tar.Header{Name: "vuelta-trust/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		return nil, err
	}
	if err := w.WriteHeader(&tar.Header{Name: strings.TrimPrefix(CertificatePath, "/"), Typeflag: tar.TypeReg, Mode: 0o444, Size: int64(len(data))}); err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// Temporary creates an immutable public-only file for mutable sandbox runners.
// It is mounted as one read-only file, never as a host directory.
func Temporary(data []byte) (string, func() error, error) {
	noop := func() error { return nil }
	if len(data) == 0 {
		return "", noop, nil
	}
	if err := Validate(data); err != nil {
		return "", noop, err
	}
	dir, err := os.MkdirTemp("", "vuelta-public-ca-")
	if err != nil {
		return "", noop, errors.New("create temporary public CA directory")
	}
	name := filepath.Join(dir, "ca.crt")
	cleanup := func() error { return errors.Join(os.Remove(name), os.Remove(dir)) }
	err = os.WriteFile(name, data, 0o444)
	if err == nil {
		// Container users can differ from the operator; a restrictive operator
		// umask must not make this public-only read-only mount unreadable.
		err = os.Chmod(name, 0o444)
	}
	if err != nil {
		_ = os.Remove(name)
		_ = os.Remove(dir)
		return "", noop, errors.New("write temporary public CA certificate")
	}
	return name, cleanup, nil
}
