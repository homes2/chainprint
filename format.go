package main

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"
)

// shorten trims long distinguished names so the table stays readable in an
// 80-column terminal. Short names are returned untouched.
func shorten(name string) string {
	const limit = 40
	if len(name) <= limit {
		return name
	}
	return name[:limit-3] + "..."
}

// statusFor classifies a link relative to now and the warning window.
func statusFor(link Link, now time.Time, warnDays int) string {
	switch {
	case !link.NotAfter.After(now):
		return "expired"
	case link.NotAfter.Sub(now) <= time.Duration(warnDays)*24*time.Hour:
		return "soon"
	default:
		return "ok"
	}
}

// writeChain prints one block per endpoint: a header, a table of links, and a
// one-line renewal summary for the earliest expiry in the chain.
func writeChain(w io.Writer, target string, links []Link, warnDays int, now time.Time) {
	fmt.Fprintf(w, "%s (%d links)\n", target, len(links))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  #\tSUBJECT\tEXPIRES\tDAYS\tSTATUS")
	for _, link := range links {
		days := int(link.NotAfter.Sub(now).Hours() / 24)
		fmt.Fprintf(tw, "  %d\t%s\t%s\t%d\t%s\n",
			link.Position,
			shorten(link.Subject),
			link.NotAfter.UTC().Format("2006-01-02"),
			days,
			statusFor(link, now, warnDays),
		)
	}
	if err := tw.Flush(); err != nil {
		return
	}
	if first, ok := soonestExpiry(links); ok {
		days := int(first.NotAfter.Sub(now).Hours() / 24)
		fmt.Fprintf(w, "renewal window: earliest link expires in %d days\n", days)
	}
}
