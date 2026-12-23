package localca

import (
	"crypto/tls"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/cfssl/csr"
	"github.com/cloudflare/cfssl/helpers"
	"github.com/cloudflare/cfssl/initca"
	"github.com/cloudflare/cfssl/transport"
	"github.com/cloudflare/cfssl/transport/ca"
	"github.com/cloudflare/cfssl/transport/core"
)

func TestEncodePEM(t *testing.T) {
	p := &pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: []byte(`¯\_(ツ)_/¯`),
	}
	t.Logf("PEM:\n%s\n\n", string(pem.EncodeToMemory(p)))
}

func TestLoadSigner(t *testing.T) {
	lca := &CA{}
	certPEM, csrPEM, keyPEM, err := initca.New(ExampleRequest())
	if err != nil {
		t.Fatal(err)
	}

	_, err = lca.CACertificate()
	if !errors.Is(err, errNotSetup) {
		t.Fatalf("expected an errNotSetup (%v), got: %v", errNotSetup, err)
	}

	_, err = lca.SignCSR(csrPEM)
	if !errors.Is(err, errNotSetup) {
		t.Fatalf("expected an errNotSetup (%v), got: %v", errNotSetup, err)
	}

	tmpDir := t.TempDir()
	lca.KeyFile = filepath.Join(tmpDir, "KeyFile")
	lca.CertFile = filepath.Join(tmpDir, "CertFile")

	err = os.WriteFile(lca.KeyFile, keyPEM, 0644)
	if err != nil {
		t.Fatal(err)
	}

	err = os.WriteFile(lca.CertFile, certPEM, 0644)
	if err != nil {
		t.Fatal(err)
	}

	err = Load(lca, ExampleSigningConfig())
	if err != nil {
		t.Fatal(err)
	}
}

var testRequest = &csr.CertificateRequest{
	CN: "Transport Test Identity",
	KeyRequest: &csr.KeyRequest{
		A: "ecdsa",
		S: 256,
	},
	Hosts: []string{"127.0.0.1"},
}

func TestNewSigner(t *testing.T) {
	req := ExampleRequest()
	lca, err := New(req, ExampleSigningConfig())
	if err != nil {
		t.Fatal(err)
	}

	csrPEM, _, err := csr.ParseRequest(testRequest)
	if err != nil {
		t.Fatal(err)
	}

	certPEM, err := lca.SignCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}

	_, err = helpers.ParseCertificatePEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}

	certPEM, err = lca.CACertificate()
	if err != nil {
		t.Fatal(err)
	}

	cert, err := helpers.ParseCertificatePEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}

	if cert.Subject.CommonName != req.CN {
		t.Fatalf("common names don't match: '%s' != '%s'", cert.Subject.CommonName, req.CN)
	}

	lca.Toggle()
	_, err = lca.SignCSR(csrPEM)
	if !errors.Is(err, errDisabled) {
		t.Fatalf("expected an errDisabled (%v), got: %v", errDisabled, err)
	}
	lca.Toggle()

	_, err = lca.SignCSR(certPEM)
	if err == nil {
		t.Fatal("shouldn't be able to sign non-CSRs")
	}

	p := &pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: []byte(`¯\_(ツ)_/¯`),
	}
	junkCSR := pem.EncodeToMemory(p)

	_, err = lca.SignCSR(junkCSR)
	if err == nil {
		t.Fatal("signing a junk CSR should fail")
	}
	t.Logf("error: %s", err)
}

// stoppableCA ends the goroutine that asks for a certificate once stopped is set.
type stoppableCA struct {
	*CA
	stopped atomic.Bool
}

func (s *stoppableCA) SignCSR(csrPEM []byte) ([]byte, error) {
	if s.stopped.Load() {
		runtime.Goexit()
	}
	return s.CA.SignCSR(csrPEM)
}

func TestListenerAutoUpdate(t *testing.T) {
	lca, err := New(ExampleRequest(), ExampleSigningConfig())
	if err != nil {
		t.Fatal(err)
	}

	testCA := &stoppableCA{CA: lca}

	newCA, pollInterval := transport.NewCA, transport.PollInterval
	defer func() {
		transport.NewCA, transport.PollInterval = newCA, pollInterval
	}()
	transport.NewCA = func(*core.Identity) (ca.CertificateAuthority, error) {
		return testCA, nil
	}
	transport.PollInterval = 100 * time.Millisecond

	tr, err := transport.New(time.Second, &core.Identity{
		Request: &csr.CertificateRequest{
			CN:         "localhost",
			Hosts:      []string{"127.0.0.1"},
			KeyRequest: csr.NewKeyRequest(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	l, err := transport.Listen("127.0.0.1:0", tr)
	if err != nil {
		t.Fatal(err)
	}
	inner := l.Listener
	defer inner.Close()
	address := inner.Addr().String()

	go func() {
		for {
			conn, err := inner.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.(*tls.Conn).Handshake()
			}()
		}
	}()

	serial := func() string {
		conn, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
	}
	first := serial()

	// Make every certificate due for renewal as soon as it is issued.
	tr.Before = 100 * 365 * 24 * time.Hour
	updates := make(chan time.Time)
	errs := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.AutoUpdate(updates, errs)
	}()
	// AutoUpdate runs forever, so end its goroutine at the next renewal. It
	// reads PollInterval, so it has to be gone before that is restored.
	defer func() {
		testCA.stopped.Store(true)
		for {
			select {
			case <-updates:
			case <-errs:
			case <-done:
				return
			}
		}
	}()

	select {
	case <-updates:
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("certificate was not reissued")
	}

	for deadline := time.Now().Add(5 * time.Second); serial() == first; {
		select {
		case err := <-errs:
			t.Fatalf("listener was not updated: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("new connections still get the old certificate")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
