package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"
)

// defaultPort is used when a target omits the port entirely.
const defaultPort = "443"

// Link is a single certificate from the chain the server offered.
type Link struct {
	Position  int
	Subject   string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	DNSNames  []string
	IsCA      bool
}

// splitTarget normalises a target into a host (used for SNI) and a dialable
// host:port pair. Bare hosts and bare IPv6 literals get defaultPort.
func splitTarget(target string) (host, address string, err error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", fmt.Errorf("empty target")
	}
	host, port, splitErr := net.SplitHostPort(target)
	if splitErr != nil {
		host, port = target, defaultPort
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", "", fmt.Errorf("target %q has no host", target)
	}
	if port == "" {
		port = defaultPort
	}
	return host, net.JoinHostPort(host, port), nil
}

// fetchChain dials the endpoint, completes a handshake, and converts the
// certificates the server sent into Links. Verification is disabled on
// purpose: the goal is to report the served chain, not to audit trust.
func fetchChain(ctx context.Context, target string, timeout time.Duration) ([]Link, error) {
	host, address, err := splitTarget(target)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: timeout}
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}
	defer raw.Close()

	conn := tls.Client(raw, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // reporting only
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("handshake %s: %w", host, err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("%s returned no certificates", host)
	}
	return buildLinks(state.PeerCertificates), nil
}

// buildLinks keeps the wire order: index 0 is the leaf the server presented.
func buildLinks(certs []*x509.Certificate) []Link {
	links := make([]Link, 0, len(certs))
	for i, cert := range certs {
		links = append(links, Link{
			Position:  i + 1,
			Subject:   cert.Subject.String(),
			Issuer:    cert.Issuer.String(),
			NotBefore: cert.NotBefore,
			NotAfter:  cert.NotAfter,
			DNSNames:  cert.DNSNames,
			IsCA:      cert.IsCA,
		})
	}
	return links
}

// soonestExpiry returns the link that expires first, which is usually the leaf.
func soonestExpiry(links []Link) (Link, bool) {
	if len(links) == 0 {
		return Link{}, false
	}
	best := links[0]
	for _, link := range links[1:] {
		if link.NotAfter.Before(best.NotAfter) {
			best = link
		}
	}
	return best, true
}
