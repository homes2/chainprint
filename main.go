package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "chain:", err)
		os.Exit(1)
	}
}

// run parses flags, collects targets from arguments or stdin, and prints one
// block per endpoint. It keeps going after a failed target and returns the
// first error so the exit code still reflects the failure.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("chain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", 8*time.Second, "dial and handshake budget per target")
	warn := fs.Int("warn", 30, "flag links expiring within this many days")
	if err := fs.Parse(args); err != nil {
		return err
	}

	targets := fs.Args()
	if len(targets) == 0 {
		scanned, err := scanTargets(stdin)
		if err != nil {
			return fmt.Errorf("read targets: %w", err)
		}
		targets = scanned
	}
	if len(targets) == 0 {
		return fmt.Errorf("no targets given: pass host:port or one target per stdin line")
	}

	out := bufio.NewWriter(stdout)
	var firstErr error
	for i, target := range targets {
		if i > 0 {
			fmt.Fprintln(out)
		}
		links, err := fetchChain(context.Background(), target, *timeout)
		if err != nil {
			fmt.Fprintf(out, "%s\terror\t%s\n", target, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		writeChain(out, target, links, *warn, time.Now())
	}
	if err := out.Flush(); err != nil {
		return err
	}
	return firstErr
}

// scanTargets reads one endpoint per line, skipping blanks and comments.
func scanTargets(r io.Reader) ([]string, error) {
	var targets []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return targets, nil
}
