package whitelist

import (
	"encoding/json"
	"net"
	"testing"
)

func TestMarshalNet(t *testing.T) {
	tv := map[string]*BasicNet{
		"test-a": NewBasicNet(),
		"test-b": NewBasicNet(),
	}

	_, n, err := net.ParseCIDR("192.168.3.0/24")
	if err != nil {
		t.Fatalf("%v", err)
	}
	tv["test-a"].Add(n)

	_, n, err = net.ParseCIDR("192.168.7.0/24")
	if err != nil {
		t.Fatalf("%v", err)
	}
	tv["test-a"].Add(n)

	out, err := json.Marshal(tv)
	if err != nil {
		t.Fatalf("%v", err)
	}

	var tvPrime map[string]*BasicNet
	err = json.Unmarshal(out, &tvPrime)
	if err != nil {
		t.Fatalf("%v", err)
	}
}

func TestMarshalNetFail(t *testing.T) {
	wl := NewBasicNet()
	badInput := `192.168.3.1/24,127.0.0.1/32`
	if err := wl.UnmarshalJSON([]byte(badInput)); err == nil {
		t.Fatal("Expected failure unmarshaling bad JSON input.")
	}

	badInput = `"192.168.3.1,127.0.0.256"`
	if err := wl.UnmarshalJSON([]byte(badInput)); err == nil {
		t.Fatal("Expected failure unmarshaling bad JSON input.")
	}
}

var testNet *BasicNet

func testAddNet(wl NetACL, ns string, t *testing.T) {
	_, n, err := net.ParseCIDR(ns)
	if err != nil {
		t.Fatalf("%v", err)
	}

	wl.Add(n)
}

func testDelNet(wl NetACL, ns string, t *testing.T) {
	_, n, err := net.ParseCIDR(ns)
	if err != nil {
		t.Fatalf("%v", err)
	}

	wl.Remove(n)
}

func TestAdd(t *testing.T) {
	// call this to make sure it doesn't panic, and to make sure
	// these code paths are executed.
	testNet = NewBasicNet()
	testNet.Add(nil)

	testAddNet(testNet, "192.168.3.0/24", t)
}

func TestRemove(t *testing.T) {
	testNet.Remove(nil)
	testDelNet(testNet, "192.168.1.1/32", t)
	testDelNet(testNet, "192.168.3.0/24", t)
}

func TestFailPermitted(t *testing.T) {
	var ip = []byte{0, 0}
	if testNet.Permitted(ip) {
		t.Fatal("Expected failure checking invalid IP address.")
	}
}

func TestUnmarshalJSONEmptyAndShortInputs(t *testing.T) {
	// BasicNet with empty string or trailing comma must not store nil *net.IPNet
	for _, raw := range []string{`""`, `"10.0.0.0/8,"`, `",10.0.0.0/8, "`} {
		var wl BasicNet
		if err := wl.UnmarshalJSON([]byte(raw)); err != nil {
			t.Fatalf("BasicNet.UnmarshalJSON(%s) unexpected error: %v", raw, err)
		}
		if len(wl.whitelist) == 0 && raw != `""` {
			t.Fatalf("expected parsed network for %s", raw)
		}
		_ = wl.Permitted(net.ParseIP("10.0.0.1"))
		if _, err := wl.MarshalJSON(); err != nil {
			t.Fatalf("BasicNet.MarshalJSON() unexpected error after %s: %v", raw, err)
		}
		_, n, _ := net.ParseCIDR("192.0.2.0/24")
		wl.Remove(n)
	}

	// Short inputs (< 2 bytes) must return error instead of panicking
	for _, bad := range [][]byte{{}, {'"'}} {
		var netWL BasicNet
		if err := netWL.UnmarshalJSON(bad); err == nil {
			t.Fatalf("expected error for BasicNet.UnmarshalJSON(%q)", bad)
		}
		var hostWL Basic
		if err := hostWL.UnmarshalJSON(bad); err == nil {
			t.Fatalf("expected error for Basic.UnmarshalJSON(%q)", bad)
		}
	}

	// Non-canonical IPv6 host in JSON must match Permitted()
	var hostWL Basic
	if err := hostWL.UnmarshalJSON([]byte(`"2001:0db8::0001"`)); err != nil {
		t.Fatalf("Basic.UnmarshalJSON IPv6 failed: %v", err)
	}
	if !hostWL.Permitted(net.ParseIP("2001:db8::1")) {
		t.Fatal("expected canonical IPv6 lookup to match whitelisted non-canonical entry")
	}
}
