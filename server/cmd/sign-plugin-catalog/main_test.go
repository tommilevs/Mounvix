package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/plugins"
)

func TestRunWithKeysSignsAndVerifiesExactRawBytes(t *testing.T) {
	currentPublic, currentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nextPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := []plugins.CatalogKey{
		{ID: "test-current", PublicKey: currentPublic, Role: "current"},
		{ID: "test-next", PublicKey: nextPublic, Role: "next"},
	}
	index := []byte("{ \"plugins\" : [] }\n")
	keyDER, err := x509.MarshalPKCS8PrivateKey(currentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	dir := t.TempDir()
	indexPath := filepath.Join(dir, "index.json")
	keyPath := filepath.Join(dir, "current-private.pem")
	signaturePath := filepath.Join(dir, "index.json.sig")
	if err := os.WriteFile(indexPath, index, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	args := []string{"--key-id", keys[0].ID, "--key-file", keyPath, "--index", indexPath, "--signature", signaturePath}
	var stdout, stderr bytes.Buffer
	if err := runWithKeys(args, keys, &stdout, &stderr); err != nil {
		t.Fatalf("sign catalog: %v; stderr=%s", err, stderr.String())
	}
	signature, err := os.ReadFile(signaturePath)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := plugins.VerifyCatalog(index, signature, keys)
	if err != nil || !catalog.Verified() || catalog.SignerKeyID != keys[0].ID {
		t.Fatalf("signed raw catalog did not verify: catalog=%+v err=%v", catalog, err)
	}

	stdout.Reset()
	stderr.Reset()
	if err := runWithKeys([]string{"--verify", "--index", indexPath, "--signature", signaturePath}, keys, &stdout, &stderr); err != nil {
		t.Fatalf("verify signed catalog: %v; stderr=%s", err, stderr.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte("verified catalog signed by test-current")) {
		t.Fatalf("verification output=%q", stdout.String())
	}

	if err := os.WriteFile(indexPath, []byte("{\"plugins\":[]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runWithKeys([]string{"--verify", "--index", indexPath, "--signature", signaturePath}, keys, &stdout, &stderr); err == nil {
		t.Fatal("verification accepted bytes different from the exact signed catalog")
	}
}

func TestRunWithKeysValidatesUnsignedCatalogStructureWithoutTrustingIt(t *testing.T) {
	validIndex := []byte(`{"plugins":[{"id":"demo","name":"Demo","version":"1.0.0","arch":["aarch64"],"assets":{"ipk":{"url":"https://raw.githubusercontent.com/tommilevs/Mounvix/main/plugins/demo/1.0.0/demo.ipk","size":10,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","arch":"aarch64"}}}]}`)
	for _, tc := range []struct {
		name    string
		data    []byte
		wantErr bool
	}{
		{name: "valid structure", data: validIndex},
		{name: "untrusted asset URL", data: []byte(strings.Replace(string(validIndex), "https://raw.githubusercontent.com/tommilevs/Mounvix/main", "https://example.invalid", 1)), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "index.json")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			err := runWithKeys([]string{"--validate-index", "--index", path}, plugins.ProductionCatalogKeys(), &stdout, &stderr)
			if tc.wantErr {
				if err == nil {
					t.Fatal("unsigned catalog structure with an untrusted URL was accepted")
				}
				return
			}
			if err != nil {
				t.Fatalf("validate unsigned catalog structure: %v; stderr=%s", err, stderr.String())
			}
			if !strings.Contains(stdout.String(), "signature not checked") {
				t.Fatalf("validation output does not clearly state signature is unchecked: %q", stdout.String())
			}
		})
	}
}

func TestRunWithKeysRejectsPEMWithUnexpectedPrefix(t *testing.T) {
	currentPublic, currentPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nextPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := []plugins.CatalogKey{
		{ID: "test-current", PublicKey: currentPublic, Role: "current"},
		{ID: "test-next", PublicKey: nextPublic, Role: "next"},
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(currentPrivate)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	dir := t.TempDir()
	indexPath := filepath.Join(dir, "index.json")
	keyPath := filepath.Join(dir, "current-private.pem")
	signaturePath := filepath.Join(dir, "index.json.sig")
	if err := os.WriteFile(indexPath, []byte(`{"plugins":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, append([]byte("unexpected prefix\n"), keyPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--key-id", keys[0].ID, "--key-file", keyPath, "--index", indexPath, "--signature", signaturePath}
	var stdout, stderr bytes.Buffer
	if err := runWithKeys(args, keys, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "exactly one PEM block") {
		t.Fatalf("unexpected PEM prefix was accepted or returned the wrong error: %v", err)
	}
}
