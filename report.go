// Copyright (c) 2026 Ewa Prycka
// SPDX-License-Identifier: MIT
//
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENCE file in the root directory of this source tree.

package main

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"
)

// Test entry statuses.
const (
	statusOK    = 0
	statusWarn  = 1
	statusError = 2
)

// thresholds holds the effective (global value or per-host override)
// thresholds used to evaluate one test entry.
type thresholds struct {
	lossWarnPct float64
	lossErrPct  float64
	countWarn   int // min number of pings over the per-packet warning latency to trigger
	countErr    int // min number of pings over the per-packet error latency to trigger
	maxWarnMs   float64
	maxErrMs    float64
	avgWarnMs   float64
	avgErrMs    float64
	dnsWarnMs   int
	dnsErrMs    int
}

// entry is one report line group: a host + address family + concrete target
// address. Every address of a range/prefix and every address family of a
// host is a separate entry.
type entry struct {
	group  string
	desc   string
	family string // "IPv4" or "IPv6"
	target netip.Addr
	isDNS  bool
	domain string

	dnsTookMs  float64
	dnsRetries int
	dnsFailed  bool
	dnsErrStr  string

	pingCount int
	interval  time.Duration
	thr       thresholds
	ping      pingStats
}

// osError returns the collected OS/network error messages (socket open,
// sendto and DNS errors) for the optional "OS error" report line.
func (e *entry) osError() string {
	var parts []string
	if e.dnsErrStr != "" {
		parts = append(parts, e.dnsErrStr)
	}
	parts = append(parts, e.ping.errs...)
	return strings.Join(parts, "; ")
}

// stats computes derived values used by both evaluation and the report.
func (e *entry) stats() (lossPct float64, lost int, avg, max, stdev float64, overWarn, overErr int) {
	sent, recv := e.ping.sent, e.ping.recv
	if e.dnsFailed {
		// the test never reached the ping stage: treat every ping as lost
		return 100.0, e.pingCount, 0, 0, 0, 0, 0
	}
	if sent == 0 {
		return 100.0, e.pingCount, 0, 0, 0, 0, 0
	}
	lost = sent - recv
	lossPct = float64(lost) / float64(sent) * 100.0
	if len(e.ping.rtts) > 0 {
		var sum float64
		for _, r := range e.ping.rtts {
			sum += r
			if r > max {
				max = r
			}
			if r > e.thr.maxWarnMs {
				overWarn++
			}
			if r > e.thr.maxErrMs {
				overErr++
			}
		}
		avg = sum / float64(len(e.ping.rtts))
		var varSum float64
		for _, r := range e.ping.rtts {
			varSum += (r - avg) * (r - avg)
		}
		stdev = math.Sqrt(varSum / float64(len(e.ping.rtts)))
	}
	return
}

// evaluate returns the entry status (OK/WARNING/ERROR) and, for every report
// category that crossed a threshold, its severity. Categories at or over
// their threshold are printed in capital letters in the report.
func (e *entry) evaluate() (int, map[string]int) {
	cats := map[string]int{}
	add := func(label string, sev int) {
		if sev > cats[label] {
			cats[label] = sev
		}
	}
	worst := statusOK
	worstOf := func() {
		for _, s := range cats {
			if s > worst {
				worst = s
			}
		}
	}

	lossPct, _, avg, max, _, overWarn, overErr := e.stats()

	if lossPct >= e.thr.lossErrPct {
		add("ping loss", statusError)
	} else if lossPct >= e.thr.lossWarnPct {
		add("ping loss", statusWarn)
	}

	if e.thr.countWarn > 0 && overWarn >= e.thr.countWarn {
		add("number of pings over latency warning threshold", statusWarn)
	}
	if e.thr.countErr > 0 && overErr >= e.thr.countErr {
		add("number of pings over latency error threshold", statusError)
	}

	if !e.dnsFailed && e.ping.recv > 0 {
		if avg >= e.thr.avgErrMs {
			add("avg ping time", statusError)
		} else if avg >= e.thr.avgWarnMs {
			add("avg ping time", statusWarn)
		}
		if max >= e.thr.maxErrMs {
			add("max ping time", statusError)
		} else if max >= e.thr.maxWarnMs {
			add("max ping time", statusWarn)
		}
	}

	if e.isDNS {
		if e.dnsFailed {
			add("dns failed retries", statusError)
		} else {
			if e.dnsRetries > 0 {
				add("dns failed retries", statusWarn)
			}
			if e.dnsTookMs >= float64(e.thr.dnsErrMs) {
				add("dns resolution time", statusError)
			} else if e.dnsTookMs >= float64(e.thr.dnsWarnMs) {
				add("dns resolution time", statusWarn)
			}
		}
	}

	// the optional "OS error" line: network/socket errors (e.g. "network is
	// unreachable") always mark the entry as failed
	if e.osError() != "" {
		add("os error", statusError)
	}

	worstOf()
	return worst, cats
}

func statusWord(s int) string {
	switch s {
	case statusWarn:
		return "WARNING"
	case statusError:
		return "ERROR"
	default:
		return "OK"
	}
}

// statusWords renders the title status per the report template:
// "WARNING and or ERROR" - both words appear when both severities were
// crossed, otherwise the single crossed one, otherwise OK.
func statusWords(cats map[string]int) string {
	var warn, err bool
	for _, s := range cats {
		if s >= statusError {
			err = true
		} else if s >= statusWarn {
			warn = true
		}
	}
	switch {
	case warn && err:
		return "WARNING ERROR"
	case err:
		return "ERROR"
	case warn:
		return "WARNING"
	default:
		return "OK"
	}
}

// title is the "Host: ..." line: target address, the configured domain
// (when the test is domain based) and the status words.
func (e *entry) title(status map[string]int) string {
	s := e.displayTarget()
	if e.isDNS && e.domain != "" && e.domain != s {
		s += " " + e.domain
	}
	return "Host: " + s + " " + statusWords(status)
}

// summary is the short one-line status message printed to stderr when a test
// finishes.
func (e *entry) summary() string {
	status, _ := e.evaluate()
	if e.dnsFailed {
		note := ""
		if osErr := e.osError(); osErr != "" {
			note = " (" + osErr + ")"
		}
		return fmt.Sprintf("%s %s %s dns failed retries=%d%s", e.displayTarget(), e.family, statusWord(status), e.dnsRetries, note)
	}
	lossPct, _, avg, _, _, _, _ := e.stats()
	note := ""
	if osErr := e.osError(); osErr != "" {
		note = " (" + osErr + ")"
	}
	return fmt.Sprintf("%s %s %s avg=%.2fms loss=%.1f%%%s", e.displayTarget(), e.family, statusWord(status), avg, lossPct, note)
}

// evaluated bundles the outcome of entry.evaluate for rendering.
type evaluated struct {
	status int
	cats   map[string]int
}

// displayTarget is the value printed after "Host:".
func (e *entry) displayTarget() string {
	if e.target.IsValid() {
		return e.target.String()
	}
	if e.domain != "" {
		return e.domain
	}
	return "?"
}

// renderReport builds the stdout report. Entries for failed tests are always
// included; verbose includes every entry.
func renderReport(entries []*entry, verbose bool) string {
	eval := make([]evaluated, len(entries))
	failed := 0
	for i, e := range entries {
		s, cats := e.evaluate()
		eval[i] = evaluated{s, cats}
		if s != statusOK {
			failed++
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Failed tests: %d\n", failed)
	for i, e := range entries {
		st := eval[i]
		if !verbose && st.status == statusOK {
			continue
		}
		b.WriteString("\n") // sections separated by a newline

		fmt.Fprintf(&b, "%s\n", e.title(st.cats))
		fmt.Fprintf(&b, "\tDescription: %s\n", e.desc)
		fmt.Fprintf(&b, "\tAddress Familiy: %s\n", e.family)
		if e.isDNS {
			fmt.Fprintf(&b, "\tDomain: %s\n", e.domain)
			statLine(&b, e, st, "dns resolution time", "%.1f ms", e.dnsTookMs)
			statLine(&b, e, st, "dns failed retries", "%d", e.dnsRetries)
		}
		lossPct, lost, avg, max, sd, overW, overE := e.stats()
		statLine(&b, e, st, "avg ping time", "%.2f", avg)
		statLine(&b, e, st, "max ping time", "%.2f", max)
		statLine(&b, e, st, "ping loss", "%.1f %%", lossPct)
		statLine(&b, e, st, "lost ping packages ", "%d", lost)
		statLine(&b, e, st, "ping time stdev", "%.2f", sd)
		statLine(&b, e, st, "number of pings over latency warning threshold", "%d", overW)
		statLine(&b, e, st, "number of pings over latency error threshold", "%d", overE)
		if osErr := e.osError(); osErr != "" {
			// optional line: OS/network errors such as "network is unreachable"
			statLine(&b, e, st, "os error", "%s", osErr)
		}
	}
	return b.String()
}

// statLine writes one report category line. Lines whose category crossed a
// threshold are prefixed with ">>> " (after the tab indentation) and their
// name is capitalized.
func statLine(b *strings.Builder, e *entry, st evaluated, label, format string, v any) {
	if st.cats[strings.TrimRight(label, " ")] > 0 {
		label = ">>> " + strings.ToUpper(label)
	}
	fmt.Fprintf(b, "\t%s: %s\n", label, fmt.Sprintf(format, v))
}
