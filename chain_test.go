package main

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"
)

func TestSplitTarget(t *testing.T) {
	cases := []struct {
		in   string
		host string
		addr string
	}{
		{"rpc.internal:443", "rpc.internal", "rpc.internal:443"},
		{"rpc.internal", "rpc.internal", "rpc.internal:443"},
		{"[2001:db8::1]:8443", "2001:db8::1", "[2001:db8::1]:8443"},
		{"  rpc.internal:9443  ", "rpc.internal", "rpc.internal:9443"},
	}
	for _, tc := range cases {
		host, addr, err := splitTarget(tc.in)
		if err != nil {
			t.Fatalf("splitTarget(%q) returned %v", tc.in, err)
		}
		if host != tc.host || addr != tc.addr {
			t.Fatalf("splitTarget(%q) = %q, %q; want %q, %q", tc.in, host, addr, tc.host, tc.addr)
		}
	}
}

func TestSplitTargetRejectsBlank(t *testing.T) {
	if _, _, err := splitTarget("   "); err == nil {
		t.Fatal("expected an error for a blank target")
	}
}

func TestBuildLinksKeepsWireOrder(t *testing.T) {
	certs := []*x509.Certificate{
		{Subject: pkix.Name{CommonName: "leaf"}, Issuer: pkix.Name{CommonName: "ca"}},
		{Subject: pkix.Name{CommonName: "ca"}, IsCA: true},
	}
	links := buildLinks(certs)
	if len(links) != 2 {
		t.Fatalf("got %d links, want 2", len(links))
	}
	if links[0].Position != 1 || links[1].Position != 2 {
		t.Fatalf("positions are %d and %d, want 1 and 2", links[0].Position, links[1].Position)
	}
	if links[0].IsCA || !links[1].IsCA {
		t.Fatal("CA flag was not carried over from the certificate")
	}
}

func TestStatusFor(t *testing.T) {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		expiry time.Time
		want   string
	}{
		{now.Add(-time.Hour), "expired"},
		{now.Add(10 * 24 * time.Hour), "soon"},
		{now.Add(200 * 24 * time.Hour), "ok"},
	}
	for _, tc := range cases {
		got := statusFor(Link{NotAfter: tc.expiry}, now, 30)
		if got != tc.want {
			t.Fatalf("statusFor(%s) = %q, want %q", tc.expiry, got, tc.want)
		}
	}
}

func TestWriteChainIncludesSummary(t *testing.T) {
	now := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	links := []Link{
		{Position: 1, Subject: "CN=leaf", NotAfter: now.Add(12 * 24 * time.Hour)},
		{Position: 2, Subject: "CN=ca", NotAfter: now.Add(900 * 24 * time.Hour)},
	}
	var buf bytes.Buffer
	writeChain(&buf, "rpc.internal:443", links, 30, now)
	out := buf.String()
	for _, want := range []string{"rpc.internal:443 (2 links)", "soon", "earliest link expires in 12 days"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

func TestScanTargets(t *testing.T) {
	in := "# rpc fleet\nrpc-a.internal:443\n\n  rpc-b.internal:8443  \n"
	targets, err := scanTargets(strings.NewReader(in))
	if err != nil {
		t.Fatalf("scanTargets returned %v", err)
	}
	if len(targets) != 2 || targets[0] != "rpc-a.internal:443" || targets[1] != "rpc-b.internal:8443" {
		t.Fatalf("unexpected targets: %v", targets)
	}
}
