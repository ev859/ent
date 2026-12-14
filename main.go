// Copyright (c) 2026 Ewa Prycka
// SPDX-License-Identifier: MIT
//
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENCE file in the root directory of this source tree.

// ent - non-interactive ICMP connectivity tester.
//
// Usage:
//
//	ent [-c /path/to/config.yaml] [-t] [-v]
//
// By default the configuration is read from /etc/ent.yaml; -c overrides the
// path. A message about where the configuration was read from is written to
// stderr.
//
// With -t the program only checks the configuration file it would normally
// use (the -c path when given, otherwise /etc/ent.yaml), reports the result
// on stderr and exits without running any tests. A missing default config
// file is an error in this mode; exit code is 2 on any config error, 0 when
// the configuration is valid.
//
// All program status output goes to stderr; stdout carries only the final
// report (meant to be captured and mailed when tests cross warning or error
// thresholds).
//
// When stdin is attached to a terminal (interactive shell) the program also
// writes a running progress status (X/Y tests finished). In non-interactive
// mode no progress status is written. Both modes print a short message to
// stderr as every test finishes.
//
// ICMP sockets are opened as unprivileged datagram ("udp") sockets when
// possible and fall back to raw sockets (root) otherwise.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"
)

const defaultConfigPath = "/etc/ent.yaml"

func main() {
	var (
		cfgPath string
		verbose bool
		testCfg bool
	)
	flag.StringVar(&cfgPath, "c", "", fmt.Sprintf("path to config file (default %s)", defaultConfigPath))
	flag.BoolVar(&verbose, "v", false, "verbose: include all hosts in the report, not just failed ones")
	flag.BoolVar(&testCfg, "t", false, "check the configuration and exit without running any tests")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s [-c config.yaml] [-t] [-v]\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	// -t: validate only the config file that would normally be used
	// (-c path when given, otherwise the default config) and exit.
	if testCfg {
		checkConfig(cfgPath)
		os.Exit(0)
	}

	cfg := loadConfigOrDie(cfgPath)
	interactive := isInteractive()
	lim := newRateLimiter(cfg.MaxGlobalICMPPacketsPerSecond)
	sem := make(chan struct{}, cfg.MaxParallelTests)
	ctx := context.Background()

	// ---- phase 1: build the list of report entries (DNS resolution) ----
	jobs := buildJobs(cfg)
	hostEntries := make([][]*entry, len(jobs))
	var wg sync.WaitGroup
	for i := range jobs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			hostEntries[i] = resolveHost(ctx, jobs[i])
		}(i)
	}
	wg.Wait()

	var entries []*entry
	for i, he := range hostEntries {
		for _, e := range he {
			e.interval = jobs[i].pingInterval
			entries = append(entries, e)
		}
	}

	// ---- phase 2: run the ping tests in parallel ----
	pr := &progress{total: len(entries), interactive: interactive}
	var wg2 sync.WaitGroup
	testID := os.Getpid() & 0xffff
	for i, e := range entries {
		if e.dnsFailed {
			pr.finish(e) // resolved-and-failed entries are already finished
			continue
		}
		wg2.Add(1)
		go func(i int, e *entry) {
			defer wg2.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			e.ping = runPing(e.target, e.pingCount, (testID+i)&0xffff, lim, e.interval)
			pr.finish(e)
		}(i, e)
	}
	wg2.Wait()

	// ---- report to stdout ----
	os.Stdout.WriteString(renderReport(entries, verbose))
}

// loadConfigOrDie loads the configuration and writes to stderr where it was
// read from. Explicitly requested config files that cannot be read are fatal;
// a missing /etc/ent.yaml falls back to the built-in defaults.
func loadConfigOrDie(path string) *Config {
	explicit := path != ""
	if path == "" {
		path = defaultConfigPath
	}
	if _, err := os.Stat(path); err != nil {
		if explicit {
			fatal(fmt.Errorf("cannot read config %s: %w", path, err))
		}
		fmt.Fprintf(os.Stderr, "ent: default config %s not found, using built-in defaults\n", defaultConfigPath)
		return DefaultConfig()
	}
	fmt.Fprintf(os.Stderr, "ent: reading config from %s\n", path)
	cfg, err := LoadConfig(path)
	if err != nil {
		fatal(err)
	}
	return cfg
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "ent: %v\n", err)
	os.Exit(2)
}

// checkConfig validates the config that a normal run would use (-c path when
// given, otherwise the default config) and reports the result on stderr.
// Unlike a normal run, a missing default config file is treated as an error:
// -t is meant to genuinely check a file. Errors exit 2.
func checkConfig(cfgPath string) {
	path := cfgPath
	if path == "" {
		path = defaultConfigPath
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		fatal(err)
	}
	hosts := 0
	for _, g := range cfg.Groups {
		hosts += len(g.Hosts)
	}
	fmt.Fprintf(os.Stderr, "ent: config %s: OK (%d groups, %d hosts)\n", path, len(cfg.Groups), hosts)
}

// ---------------------------------------------------------------------------
// entry building
// ---------------------------------------------------------------------------

// hostJob is a host together with its effective thresholds and ping count.
type hostJob struct {
	cfg          *Config
	group        *Group
	host         *Host
	thr          thresholds
	pingCount    int
	pingInterval time.Duration
}

func buildJobs(cfg *Config) []*hostJob {
	var jobs []*hostJob
	for _, g := range cfg.Groups {
		for _, h := range g.Hosts {
			thr := effectiveThresholds(cfg, h)
			pingCount := cfg.DefaultTestPingCount
			if h.PingCount != nil {
				pingCount = *h.PingCount
			}
			interval := time.Duration(cfg.DefaultTestPingIntervalMs) * time.Millisecond
			jobs = append(jobs, &hostJob{cfg: cfg, group: g, host: h, thr: thr, pingCount: pingCount, pingInterval: interval})
		}
	}
	return jobs
}

// effectiveThresholds merges global config values with per-host overrides.
func effectiveThresholds(cfg *Config, h *Host) thresholds {
	t := thresholds{
		lossWarnPct: cfg.TestPacketLossWarningThresholdPercent,
		lossErrPct:  cfg.TestPacketLossErrorThresholdPercent,
		countWarn:   cfg.TestPacketLossCountWarningPercent,
		countErr:    cfg.TestPacketLossCountErrorPercent,
		maxWarnMs:   cfg.TestMaxPacketLatencyWarningThresholdMs,
		maxErrMs:    cfg.TestMaxPacketLatencyErrorThresholdMs,
		avgWarnMs:   cfg.TestAvgPacketLatencyWarningThresholdMs,
		avgErrMs:    cfg.TestAvgPacketLatencyErrorThresholdMs,
		dnsWarnMs:   cfg.TestDNSResolutionTimeWarningMs,
		dnsErrMs:    cfg.TestDNSResolutionTimeErrorMs,
	}
	if h.DNSResolutionTimeWarningMs != nil {
		t.dnsWarnMs = *h.DNSResolutionTimeWarningMs
	}
	if h.DNSResolutionTimeErrorMs != nil {
		t.dnsErrMs = *h.DNSResolutionTimeErrorMs
	}
	return t
}

// resolveHost turns one configured host into report entries. Domain based
// hosts are resolved first; every resolved (or configured) address of every
// address family becomes one entry.
func resolveHost(ctx context.Context, j *hostJob) []*entry {
	h := j.host
	if h.Domain != "" {
		return resolveHostDomain(ctx, j)
	}
	var entries []*entry
	if h.IPv4 != "" {
		addrs, err := expandIPSpec(h.IPv4, 4)
		if err != nil {
			// validation runs at config load; keep a defensive entry anyway
			entries = append(entries, &entry{
				group: j.group.Name, desc: h.Description, family: "IPv4",
				dnsFailed: false, thr: j.thr, pingCount: j.pingCount,
				ping: pingStats{sent: j.pingCount, errs: []string{err.Error()}},
			})
			return entries
		}
		for _, a := range addrs {
			entries = append(entries, newStaticEntry(j, a, "IPv4"))
		}
	}
	if h.IPv6 != "" {
		addrs, err := expandIPSpec(h.IPv6, 6)
		if err != nil {
			entries = append(entries, &entry{
				group: j.group.Name, desc: h.Description, family: "IPv6",
				thr: j.thr, pingCount: j.pingCount,
				ping: pingStats{sent: j.pingCount, errs: []string{err.Error()}},
			})
			return entries
		}
		for _, a := range addrs {
			entries = append(entries, newStaticEntry(j, a, "IPv6"))
		}
	}
	return entries
}

func newStaticEntry(j *hostJob, a netip.Addr, family string) *entry {
	return &entry{
		group: j.group.Name, desc: j.host.Description,
		family: family, target: a,
		thr: j.thr, pingCount: j.pingCount,
	}
}

func resolveHostDomain(ctx context.Context, j *hostJob) []*entry {
	h := j.host
	want4, want6 := !h.DNSDisableIPv4, !h.DNSDisableIPv6

	timeoutMs := j.cfg.TestDNSResolutionTimeoutMs
	if j.host.TestDNSResolutionTimeoutMs != nil {
		timeoutMs = *j.host.TestDNSResolutionTimeoutMs
	}
	if j.host.DNSTimeoutMs != nil { // dns_timeout_ms wins
		timeoutMs = *j.host.DNSTimeoutMs
	}
	retries := j.cfg.TestRetryOnDNSFailureCount
	if j.host.DNSRetryCount != nil {
		retries = *j.host.DNSRetryCount
	}

	res := newDNSResolver(h.CustomDNSServer, timeoutMs, retries)
	v4, v6 := res.resolveDomain(ctx, h.Domain, want4, want6)

	var entries []*entry
	add := func(fam string, r dnsResult) {
		if r.failed {
			fmt.Fprintf(os.Stderr, "ent: dns error %s (%s): %s\n", h.Domain, fam, r.errStr)
			entries = append(entries, &entry{
				group: j.group.Name, desc: h.Description, family: fam,
				isDNS: true, domain: h.Domain,
				dnsTookMs: r.tookMs, dnsRetries: r.retries,
				dnsFailed: true, dnsErrStr: r.errStr,
				thr: j.thr, pingCount: j.pingCount,
			})
			return
		}
		for _, a := range r.addrs {
			entries = append(entries, &entry{
				group: j.group.Name, desc: h.Description, family: fam,
				target: a, isDNS: true, domain: h.Domain,
				dnsTookMs: r.tookMs, dnsRetries: r.retries,
				thr: j.thr, pingCount: j.pingCount,
			})
		}
	}
	if want4 {
		add("IPv4", v4)
	}
	if want6 {
		add("IPv6", v6)
	}
	return entries
}

// ---------------------------------------------------------------------------
// progress output (stderr)
// ---------------------------------------------------------------------------

type progress struct {
	mu          sync.Mutex
	total       int
	doneCount   int
	interactive bool
}

func (p *progress) finish(e *entry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.doneCount++
	if p.interactive {
		// interactive shell mode: status of progress + short test message
		fmt.Fprintf(os.Stderr, "[%d/%d] %s\n", p.doneCount, p.total, e.summary())
	} else {
		// non-interactive mode: short test message only, no progress status
		fmt.Fprintf(os.Stderr, "%s\n", e.summary())
	}
}

func isInteractive() bool {
	return isTTY(os.Stdin)
}
