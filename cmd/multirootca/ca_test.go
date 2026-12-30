package main

import (
	"crypto"
	"crypto/x509"
	"strings"
	"testing"

	cfconfig "github.com/cloudflare/cfssl/config"
	"github.com/cloudflare/cfssl/csr"
	"github.com/cloudflare/cfssl/helpers"
	"github.com/cloudflare/cfssl/initca"
	"github.com/cloudflare/cfssl/multiroot/config"
	"github.com/cloudflare/cfssl/signer"
	"github.com/cloudflare/cfssl/whitelist"
)

func TestLoadSignersMLDSA(t *testing.T) {
	// Sign the same ECDSA request under each label. The issuer determines
	// the signature algorithm, independently of the key in the CSR.
	req, _, err := csr.ParseRequest(&csr.CertificateRequest{CN: "leaf.example", KeyRequest: csr.NewKeyRequest()})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		key  csr.KeyRequest
		want x509.SignatureAlgorithm
	}{
		{csr.KeyRequest{A: "ecdsa", S: 256}, x509.ECDSAWithSHA256},
		{csr.KeyRequest{A: "mldsa44"}, x509.MLDSA44},
		{csr.KeyRequest{A: "mldsa65"}, x509.MLDSA65},
		{csr.KeyRequest{A: "mldsa87"}, x509.MLDSA87},
	}
	roots := config.RootList{}
	for _, tt := range tests {
		label := tt.key.Algo()
		certPEM, _, keyPEM, err := initca.New(&csr.CertificateRequest{CN: label, KeyRequest: &tt.key})
		if err != nil {
			t.Fatalf("%s: creating CA: %v", label, err)
		}
		cert, err := helpers.ParseCertificatePEM(certPEM)
		if err != nil {
			t.Fatalf("%s: parsing CA certificate: %v", label, err)
		}
		key, err := helpers.ParsePrivateKeyPEM(keyPEM)
		if err != nil {
			t.Fatalf("%s: parsing CA key: %v", label, err)
		}
		roots[label] = &config.Root{
			PrivateKey:  key,
			Certificate: cert,
			Config:      &cfconfig.Signing{Default: cfconfig.DefaultConfig()},
		}
	}
	loaded := map[string]signer.Signer{}
	if err := loadSigners(roots, loaded, map[string]whitelist.NetACL{}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		label := tt.key.Algo()
		t.Run(label, func(t *testing.T) {
			s := loaded[label]
			if s == nil {
				t.Fatal("signer not registered")
			}
			pem, err := s.Sign(signer.SignRequest{Request: string(req)})
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := helpers.ParseCertificatePEM(pem)
			if err != nil {
				t.Fatal(err)
			}
			if leaf.SignatureAlgorithm != tt.want {
				t.Errorf("signature algorithm = %v, want %v", leaf.SignatureAlgorithm, tt.want)
			}
			if err := leaf.CheckSignatureFrom(roots[label].Certificate); err != nil {
				t.Fatalf("checking signature against labelled CA: %v", err)
			}
		})
	}
}

func TestLoadSignersRejectsUnsupportedKey(t *testing.T) {
	type unsupportedKey struct{ crypto.Signer }
	loadedSigners := map[string]signer.Signer{}
	loadedWhitelists := map[string]whitelist.NetACL{}
	err := loadSigners(config.RootList{
		"unsupported": {PrivateKey: unsupportedKey{}, ACL: whitelist.NewBasicNet()},
	}, loadedSigners, loadedWhitelists)
	if err == nil {
		t.Fatal("loadSigners accepted an unsupported private key")
	}
	if !strings.Contains(err.Error(), `load signer "unsupported": unsupported private key type`) {
		t.Fatalf("loadSigners error = %q, want label and parseSigner error", err)
	}
	if len(loadedSigners) != 0 {
		t.Fatalf("loadSigners registered %d signer(s) after rejecting the root", len(loadedSigners))
	}
	if len(loadedWhitelists) != 0 {
		t.Fatalf("loadSigners registered %d whitelist(s) after rejecting the root", len(loadedWhitelists))
	}
}
