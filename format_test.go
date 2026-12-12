package main

import (
	"strings"
	"testing"
)

func TestShorten(t *testing.T) {
	short := "CN=rpc.internal"
	if got := shorten(short); got != short {
		t.Fatalf("shorten(%q) = %q, want it unchanged", short, got)
	}
	long := strings.Repeat("a", 60)
	got := shorten(long)
	if len(got) != 40 || !strings.HasSuffix(got, "...") {
		t.Fatalf("shorten returned %q, want 40 characters ending in ...", got)
	}
}

func TestSplitTargetBareIPv6(t *testing.T) {
	host, addr, err := splitTarget("2001:db8::1")
	if err != nil {
		t.Fatalf("splitTarget returned %v", err)
	}
	if host != "2001:db8::1" || addr != "[2001:db8::1]:443" {
		t.Fatalf("got %q and %q, want the literal and its dialable form", host, addr)
	}
}
