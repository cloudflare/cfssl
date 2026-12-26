package certinfo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"testing"
)

func TestMarshalCSRIncludesECDSACurveName(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "example.com"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	body, err := marshalCSR(csr)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		PublicKey struct {
			Curve struct {
				Name    string
				BitSize int
			}
			X any
			Y any
		}
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out.PublicKey.Curve.Name != "P-256" {
		t.Fatalf("Curve.Name = %q, want P-256", out.PublicKey.Curve.Name)
	}
	if out.PublicKey.Curve.BitSize != 256 {
		t.Fatalf("Curve.BitSize = %d, want 256", out.PublicKey.Curve.BitSize)
	}
	if out.PublicKey.X == nil || out.PublicKey.Y == nil {
		t.Fatal("missing public key coordinates")
	}
}
