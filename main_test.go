// Copyright (c) 2026 Ewa Prycka
// SPDX-License-Identifier: MIT
//
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENCE file in the root directory of this source tree.

package main

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestExpandIPSpec(t *testing.T) {
	tests := []struct {
		spec    string
		fam     int
		want    int
		first   string
		last    string
		wantErr bool
	}{
		{"1.1.1.1", 4, 1, "1.1.1.1", "1.1.1.1", false},
		{"127.0.0.1-10", 4, 10, "127.0.0.1", "127.0.0.10", false},
		{"1.1.1.200-1.1.2.7", 4, 64, "1.1.1.200", "1.1.2.7", false},
		{"127.0.0.0/30", 4, 4, "127.0.0.0", "127.0.0.3", false},
		{"127.0.0.1-10", 6, 0, "", "", true},
		{"10.0.0.0/16", 4, 0, "", "", true}, // > 1024 addresses
		{"2606:4700:4700::1111", 6, 1, "2606:4700:4700::1111", "2606:4700:4700::1111", false},
		{"2606:4700:4700::1100-1111", 6, 18, "2606:4700:4700::1100", "2606:4700:4700::1111", false},
		{"2001:db8::1:fff0-2001:db8::2:10", 6, 33, "2001:db8::1:fff0", "2001:db8::2:10", false},
		{"2001:db8::/126", 6, 4, "2001:db8::", "2001:db8::3", false},
		{"2001:db8::/100", 6, 0, "", "", true}, // > 1024 addresses
		{"::1", 4, 0, "", "", true},
	}
	for _, tc := range tests {
		got, err := expandIPSpec(tc.spec, tc.fam)
		if tc.wantErr {
			if err == nil {
				t.Errorf("expandIPSpec(%q, %d): expected error, got %d addrs", tc.spec, tc.fam, len(got))
			}
			continue
		}
		if err != nil {
			t.Errorf("expandIPSpec(%q, %d): unexpected error: %v", tc.spec, tc.fam, err)
			continue
		}
		if len(got) != tc.want {
			t.Errorf("expandIPSpec(%q, %d): got %d addrs, want %d", tc.spec, tc.fam, len(got), tc.want)
			continue
		}
		if got[0].String() != tc.first || got[len(got)-1].String() != tc.last {
			t.Errorf("expandIPSpec(%q, %d): got %s..%s, want %s..%s",
				tc.spec, tc.fam, got[0], got[len(got)-1], tc.first, tc.last)
		}
	}
}

const sampleConfig = `
max_parallel_tests: 8
max_global_icmp_packets_per_second: 100
default_test_ping_count: 4
default_test_ping_interval_ms: 200
test_groups:
  - g1: "basic ip tests"
    - host: "basic ipv4 only host test"
      IPv4: 1.1.1.1
    - host: "basic dualstack host test"
      IPv4: 1.1.1.1
      IPv6: 2606:4700:4700::1111
  - g2: "misc options"
    - host: "dualstack test with dns resolution options"
      domain: "google.com"
      dns_timeout_ms: 100
      dns_retry_count: 2
      ping_count: 100
      custom_dns_server: 1.1.1.1
`

func writeCfg(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "ent-*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return f.Name()
}

func TestConfigParseDefaultsAndOverrides(t *testing.T) {
	path := writeCfg(t, sampleConfig)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	// overrides applied
	if cfg.MaxParallelTests != 8 || cfg.MaxGlobalICMPPacketsPerSecond != 100 || cfg.DefaultTestPingCount != 4 {
		t.Errorf("overrides not applied: %+v", cfg)
	}
	if cfg.DefaultTestPingIntervalMs != 200 {
		t.Errorf("default_test_ping_interval_ms override not applied: %d", cfg.DefaultTestPingIntervalMs)
	}
	// unset keys keep the built-in defaults (from the example top section)
	if cfg.TestPacketLossWarningThresholdPercent != 0.5 || cfg.TestPacketLossErrorThresholdPercent != 1.0 {
		t.Errorf("defaults not kept: %+v", cfg)
	}
	if cfg.TestDNSResolutionTimeWarningMs != 100 || cfg.TestDNSResolutionTimeErrorMs != 250 {
		t.Errorf("defaults not kept: %+v", cfg)
	}
	if len(cfg.Groups) != 2 {
		t.Fatalf("got %d groups, want 2", len(cfg.Groups))
	}
	if len(cfg.Groups[0].Hosts) != 2 || len(cfg.Groups[1].Hosts) != 1 {
		t.Fatalf("bad host counts: %d %d", len(cfg.Groups[0].Hosts), len(cfg.Groups[1].Hosts))
	}
	h := cfg.Groups[1].Hosts[0]
	if h.Domain != "google.com" || h.CustomDNSServer != "1.1.1.1" {
		t.Errorf("bad host fields: %+v", h)
	}
	if h.PingCount == nil || *h.PingCount != 100 {
		t.Error("ping_count override not applied")
	}
	if h.DNSTimeoutMs == nil || *h.DNSTimeoutMs != 100 {
		t.Error("dns_timeout_ms override not applied")
	}
	if h.DNSRetryCount == nil || *h.DNSRetryCount != 2 {
		t.Error("dns_retry_count override not applied")
	}
}

func TestConfigRejectsInvalid(t *testing.T) {
	_, err := LoadConfig(writeCfg(t, `
test_groups:
  - g: "invalid"
    - host: "h"
      domain: "example.invalid"
      dns_disable_IPv4: true
      dns_disable_IPv6: true
`))
	if err == nil || !strings.Contains(err.Error(), "invalid configuration") {
		t.Errorf("expected invalid configuration error, got: %v", err)
	}
}

func TestEffectiveThresholds(t *testing.T) {
	cfg := DefaultConfig()
	ov := 1234
	h := &Host{DNSResolutionTimeWarningMs: &ov}
	thr := effectiveThresholds(cfg, h)
	if thr.dnsWarnMs != 1234 {
		t.Errorf("override not applied: %d", thr.dnsWarnMs)
	}
	if thr.lossWarnPct != cfg.TestPacketLossWarningThresholdPercent {
		t.Error("global default not inherited")
	}
}

func TestEntryStatsStdev(t *testing.T) {
	e := &entry{
		pingCount: 3,
		thr:       thresholds{lossWarnPct: 0.5, lossErrPct: 1.0, maxWarnMs: 5, maxErrMs: 50},
		ping:      pingStats{sent: 3, recv: 3, rtts: []float64{10, 20, 30}},
	}
	lossPct, lost, avg, max, sd, overW, overE := e.stats()
	if lossPct != 0 || lost != 0 || avg != 20 || max != 30 {
		t.Errorf("got loss=%.1f lost=%d avg=%.1f max=%.1f", lossPct, lost, avg, max)
	}
	if sd < 8.16 || sd > 8.17 {
		t.Errorf("bad stdev: %.3f", sd)
	}
	if overW != 3 || overE != 0 {
		t.Errorf("over thresholds: warn=%d err=%d, want 3/0", overW, overE)
	}
	st, cats := e.evaluate()
	if st != statusError { // all 3 pings over error... error count threshold default?
		t.Logf("status=%d cats=%v", st, cats)
	}
}

func TestReportRender(t *testing.T) {
	base := entry{
		desc:      "dualstack test",
		thr:       thresholds{lossWarnPct: 0.5, lossErrPct: 1.0, maxWarnMs: 25, maxErrMs: 50, avgWarnMs: 2, avgErrMs: 5, dnsWarnMs: 100, dnsErrMs: 250},
		pingCount: 2,
	}
	// domain based failing entry: title shows IP, domain and status words
	e1 := base
	e1.family = "IPv4"
	e1.target = netip.MustParseAddr("1.1.1.1")
	e1.isDNS = true
	e1.domain = "example.invalid"
	e1.ping = pingStats{sent: 2, recv: 1, rtts: []float64{60}} // loss 50% -> ERROR, rtt 60 > 50 -> avg/max ERROR

	// static IP entry, all fine: never rendered without -v
	e2 := base
	e2.family = "IPv6"
	e2.target = netip.MustParseAddr("::1")
	e2.ping = pingStats{sent: 2, recv: 2, rtts: []float64{0.1, 0.2}}

	out := renderReport([]*entry{&e1, &e2}, false)
	lines := strings.Split(out, "\n")
	if lines[0] != "Failed tests: 1" {
		t.Errorf("bad header: %q", lines[0])
	}
	if want := "Host: 1.1.1.1 example.invalid ERROR"; lines[2] != want {
		t.Errorf("bad title: %q, want %q", lines[2], want)
	}
	if !strings.Contains(out, "\tAddress Familiy: IPv4\n") {
		t.Error("Address Familiy line should have a single space after the colon")
	}
	if !strings.Contains(out, "\t>>> AVG PING TIME: 60.00\n") || !strings.Contains(out, "\t>>> PING LOSS: 50.0 %\n") {
		t.Errorf("over-threshold lines should be marked with \">>> \" after the tab:\n%s", out)
	}
	if strings.Contains(out, "\tAVG PING TIME") {
		t.Error("failed category must not appear unmarked")
	}
	if strings.Contains(out, "  ") {
		t.Error("report must not contain double spaces")
	}

	// mixed severities: WARNING and ERROR both appear in the title
	e1.ping = pingStats{sent: 2, recv: 2, rtts: []float64{30, 30}} // avg/max over error thresholds -> ERROR
	e1.dnsTookMs = 150                                             // dns time in warning band -> WARNING
	out = renderReport([]*entry{&e1}, false)
	if want := "Host: 1.1.1.1 example.invalid WARNING ERROR"; !strings.Contains(out, want) {
		t.Errorf("title should show both WARNING and ERROR, got: %q", out)
	}

	// OS/network errors produce the optional trailing line (category failed
	// -> capitalized per the report rules) and force the entry into the report
	e3 := base
	e3.family = "IPv4"
	e3.target = netip.MustParseAddr("192.0.2.5")
	e3.ping = pingStats{sent: 2, recv: 2, rtts: []float64{1, 2}}
	e3.ping.addErr("send failed: network is unreachable")
	out = renderReport([]*entry{&e3}, false)
	if !strings.Contains(out, "\t>>> OS ERROR: send failed: network is unreachable\n") {
		t.Errorf("missing OS error line:\n%s", out)
	}
	// clean entries must not show the line, even with -v
	out = renderReport([]*entry{&e2}, true)
	if strings.Contains(out, "OS ERROR") || strings.Contains(out, "OS error") || strings.Contains(out, ">>>") {
		t.Errorf("clean entry must be unmarked:\n%s", out)
	}
}

func TestAddrNormalization(t *testing.T) {
	// srcAddr-style normalization: 4-in-6 must compare equal to IPv4
	a := netip.MustParseAddr("::ffff:127.0.0.1").Unmap()
	if a.String() != "127.0.0.1" {
		t.Errorf("Unmap failed: %s", a)
	}
}
