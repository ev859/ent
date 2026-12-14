// Copyright (c) 2026 Ewa Prycka
// SPDX-License-Identifier: MIT
//
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENCE file in the root directory of this source tree.

// Package main implements ent, a non-interactive ICMP connectivity tester.
//
// Configuration is a small YAML subset (see config_example.yaml). Since the
// program may not depend on anything outside the standard library (plus
// golang.org/x/net/icmp), a minimal parser for the needed subset lives here.
package main

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Hard limits required by the config format.
const (
	maxGroups             = 256
	maxHostsPerGroup      = 1024
	maxIPsPerAddressRange = 1024
)

// Config holds global (default) settings and all test groups.
type Config struct {
	MaxParallelTests              int
	MaxGlobalICMPPacketsPerSecond int

	TestPacketLossWarningThresholdPercent float64
	TestPacketLossErrorThresholdPercent   float64
	TestPacketLossCountWarningPercent     int
	TestPacketLossCountErrorPercent       int

	TestMaxPacketLatencyWarningThresholdMs float64
	TestMaxPacketLatencyErrorThresholdMs   float64
	TestAvgPacketLatencyWarningThresholdMs float64
	TestAvgPacketLatencyErrorThresholdMs   float64

	TestDNSResolutionTimeoutMs     int
	TestDNSResolutionTimeWarningMs int
	TestDNSResolutionTimeErrorMs   int
	TestRetryOnDNSFailureCount     int

	DefaultTestPingCount      int
	DefaultTestPingIntervalMs int // milliseconds between pings within one test

	Groups []*Group
}

// Group is a named set of hosts from test_groups.
type Group struct {
	Name        string
	Description string
	Hosts       []*Host
}

// Host is a single test entry inside a group.
type Host struct {
	Description string

	IPv4   string // address, range ("127.0.0.1-10", "1.1.1.200-1.1.2.7") or CIDR ("127.0.0.0/30")
	IPv6   string
	Domain string

	DNSDisableIPv4 bool
	DNSDisableIPv6 bool

	CustomDNSServer string

	// per-host overrides (nil = use global default)
	PingCount                  *int
	DNSTimeoutMs               *int // dns_timeout_ms
	TestDNSResolutionTimeoutMs *int // test_dns_resolution_timeout_ms
	DNSRetryCount              *int
	DNSResolutionTimeWarningMs *int
	DNSResolutionTimeErrorMs   *int
}

// DefaultConfig returns the built-in defaults: the values from the top
// section of config_example.yaml. They are used when /etc/ent.yaml does not
// exist or when the user config omits keys.
func DefaultConfig() *Config {
	return &Config{
		MaxParallelTests:              8,
		MaxGlobalICMPPacketsPerSecond: 10,

		TestPacketLossWarningThresholdPercent: 0.5,
		TestPacketLossErrorThresholdPercent:   1.0,
		TestPacketLossCountWarningPercent:     1,
		TestPacketLossCountErrorPercent:       1,

		TestMaxPacketLatencyWarningThresholdMs: 25,
		TestMaxPacketLatencyErrorThresholdMs:   50,
		TestAvgPacketLatencyWarningThresholdMs: 2,
		TestAvgPacketLatencyErrorThresholdMs:   5,

		TestDNSResolutionTimeoutMs:     1000,
		TestDNSResolutionTimeWarningMs: 100,
		TestDNSResolutionTimeErrorMs:   250,
		TestRetryOnDNSFailureCount:     0,

		DefaultTestPingCount:      30,
		DefaultTestPingIntervalMs: 1000,
	}
}

// LoadConfig reads and validates a config file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read config %s: %w", path, err)
	}
	cfg := DefaultConfig()
	if err := cfg.parse(string(data)); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// ---------------------------------------------------------------------------
// minimal YAML-subset parsing
// ---------------------------------------------------------------------------

type yamlLine struct {
	indent int
	text   string
}

func splitLines(data string) []yamlLine {
	var out []yamlLine
	for _, raw := range strings.Split(data, "\n") {
		s := stripComment(strings.TrimRight(raw, " \t\r"))
		if strings.TrimSpace(s) == "" {
			continue
		}
		indent := 0
		for indent < len(s) && s[indent] == ' ' {
			indent++
		}
		out = append(out, yamlLine{indent: indent, text: strings.TrimLeft(s, " \t")})
	}
	return out
}

// stripComment removes an unquoted '#' comment from a line.
func stripComment(s string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return strings.TrimRight(s[:i], " \t")
			}
		}
	}
	return s
}

// splitKV splits "key: value" on the first colon (values may contain ':').
func splitKV(s string) (key, val string, ok bool) {
	i := strings.Index(s, ":")
	if i < 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
}

func unquote(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseBool(key, val string) (bool, error) {
	if val == "" {
		return false, fmt.Errorf("key %q: empty value", key)
	}
	b, err := strconv.ParseBool(val)
	if err != nil {
		return false, fmt.Errorf("key %q: %q is not a boolean", key, val)
	}
	return b, nil
}

func parseInt(key, val string) (int, error) {
	n, err := strconv.Atoi(val)
	if err != nil {
		return 0, fmt.Errorf("key %q: %q is not an integer", key, val)
	}
	return n, nil
}

func parseFloat(key, val string) (float64, error) {
	f, err := strconv.ParseFloat(val, 64)
	if err != nil {
		return 0, fmt.Errorf("key %q: %q is not a number", key, val)
	}
	return f, nil
}

// parse fills cfg from YAML source text.
func (c *Config) parse(data string) error {
	lines := splitLines(data)
	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		if ln.indent != 0 {
			// nested lines are consumed by their section parser
			continue
		}
		if ln.text == "test_groups:" {
			groups, next, err := c.parseGroups(lines, i+1)
			if err != nil {
				return err
			}
			c.Groups = groups
			i = next - 1
			continue
		}
		key, val, ok := splitKV(ln.text)
		if !ok {
			return fmt.Errorf("line %d: expected \"key: value\", got %q", i+1, ln.text)
		}
		if val == "" {
			return fmt.Errorf("line %d: key %q has no value", i+1, key)
		}
		if err := c.setScalar(key, val); err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
	}
	return nil
}

func (c *Config) setScalar(key, val string) error {
	var err error
	switch key {
	case "max_parallel_tests":
		c.MaxParallelTests, err = parseInt(key, val)
	case "max_global_icmp_packets_per_second":
		c.MaxGlobalICMPPacketsPerSecond, err = parseInt(key, val)
	case "max_icmp_packets_per_second": // deprecated alias of the key above
		c.MaxGlobalICMPPacketsPerSecond, err = parseInt(key, val)
	case "test_packet_loss_warning_threshold_percent":
		c.TestPacketLossWarningThresholdPercent, err = parseFloat(key, val)
	case "test_packet_loss_error_threshold_percent":
		c.TestPacketLossErrorThresholdPercent, err = parseFloat(key, val)
	case "test_packet_loss_count_warning_percent":
		c.TestPacketLossCountWarningPercent, err = parseInt(key, val)
	case "test_packet_loss_count_error_percent":
		c.TestPacketLossCountErrorPercent, err = parseInt(key, val)
	case "test_max_packet_latency_warning_threshold_percent_ms":
		c.TestMaxPacketLatencyWarningThresholdMs, err = parseFloat(key, val)
	case "test_max_packet_latency_error_threshold_percent_ms":
		c.TestMaxPacketLatencyErrorThresholdMs, err = parseFloat(key, val)
	case "test_avg_packet_latency_warning_threshold_percent_ms":
		c.TestAvgPacketLatencyWarningThresholdMs, err = parseFloat(key, val)
	case "test_avg_packet_latency_error_threshold_percent_ms":
		c.TestAvgPacketLatencyErrorThresholdMs, err = parseFloat(key, val)
	case "test_dns_resolution_timeout_ms":
		c.TestDNSResolutionTimeoutMs, err = parseInt(key, val)
	case "test_dns_resolution_time_warning_ms":
		c.TestDNSResolutionTimeWarningMs, err = parseInt(key, val)
	case "test_dns_resolution_time_error_ms":
		c.TestDNSResolutionTimeErrorMs, err = parseInt(key, val)
	case "test_retry_on_dns_failure_count":
		c.TestRetryOnDNSFailureCount, err = parseInt(key, val)
	case "default_test_ping_count":
		c.DefaultTestPingCount, err = parseInt(key, val)
	case "default_test_ping_interval_ms":
		c.DefaultTestPingIntervalMs, err = parseInt(key, val)
	default:
		return fmt.Errorf("unknown config key %q", key)
	}
	return err
}

// parseGroups parses the indented body of test_groups: starting at start,
// until the indentation returns to the top level. Returns the groups and the
// index of the first line after the section.
func (c *Config) parseGroups(lines []yamlLine, start int) ([]*Group, int, error) {
	if start >= len(lines) {
		return nil, start, fmt.Errorf("test_groups: empty")
	}
	var groups []*Group
	var cur *Group
	var curHost *Host

	j := start
	for ; j < len(lines) && lines[j].indent > 0; j++ {
		ln := lines[j]
		if strings.HasPrefix(ln.text, "- ") || ln.text == "-" {
			body := strings.TrimSpace(strings.TrimPrefix(ln.text, "-"))
			key, val, ok := splitKV(body)
			if !ok {
				return nil, 0, fmt.Errorf("line %d: expected \"key: value\", got %q", j+1, ln.text)
			}
			if key == "host" {
				if cur == nil {
					return nil, 0, fmt.Errorf("line %d: host outside of a group", j+1)
				}
				curHost = &Host{Description: unquote(val)}
				cur.Hosts = append(cur.Hosts, curHost)
			} else {
				cur = &Group{Name: key, Description: unquote(val)}
				curHost = nil
				groups = append(groups, cur)
			}
			continue
		}
		key, val, ok := splitKV(ln.text)
		if !ok {
			return nil, 0, fmt.Errorf("line %d: expected \"key: value\", got %q", j+1, ln.text)
		}
		if curHost == nil {
			return nil, 0, fmt.Errorf("line %d: key %q outside of a host entry", j+1, key)
		}
		if err := setHostKey(curHost, key, val); err != nil {
			return nil, 0, fmt.Errorf("line %d: %w", j+1, err)
		}
	}
	return groups, j, nil
}

func setHostKey(h *Host, key, val string) error {
	switch strings.ToLower(key) {
	case "ipv4":
		h.IPv4 = unquote(val)
	case "ipv6":
		h.IPv6 = unquote(val)
	case "domain":
		h.Domain = unquote(val)
	case "dns_disable_ipv4":
		b, err := parseBool(key, val)
		if err != nil {
			return err
		}
		h.DNSDisableIPv4 = b
	case "dns_disable_ipv6":
		b, err := parseBool(key, val)
		if err != nil {
			return err
		}
		h.DNSDisableIPv6 = b
	case "custom_dns_server":
		h.CustomDNSServer = unquote(val)
	case "ping_count":
		n, err := parseInt(key, val)
		if err != nil {
			return err
		}
		h.PingCount = &n
	case "dns_timeout_ms":
		n, err := parseInt(key, val)
		if err != nil {
			return err
		}
		h.DNSTimeoutMs = &n
	case "test_dns_resolution_timeout_ms":
		n, err := parseInt(key, val)
		if err != nil {
			return err
		}
		h.TestDNSResolutionTimeoutMs = &n
	case "dns_retry_count":
		n, err := parseInt(key, val)
		if err != nil {
			return err
		}
		h.DNSRetryCount = &n
	case "test_dns_resolution_time_warning_ms":
		n, err := parseInt(key, val)
		if err != nil {
			return err
		}
		h.DNSResolutionTimeWarningMs = &n
	case "test_dns_resolution_time_error_ms":
		n, err := parseInt(key, val)
		if err != nil {
			return err
		}
		h.DNSResolutionTimeErrorMs = &n
	default:
		return fmt.Errorf("unknown host key %q", key)
	}
	return nil
}

// validate checks the semantic constraints required by the config format.
func (c *Config) validate() error {
	if c.MaxParallelTests < 1 {
		return fmt.Errorf("max_parallel_tests must be >= 1")
	}
	if c.MaxGlobalICMPPacketsPerSecond < 1 {
		return fmt.Errorf("max_global_icmp_packets_per_second must be >= 1")
	}
	if c.DefaultTestPingCount < 1 {
		return fmt.Errorf("default_test_ping_count must be >= 1")
	}
	if c.DefaultTestPingIntervalMs < 1 {
		return fmt.Errorf("default_test_ping_interval_ms must be >= 1")
	}
	if c.Groups == nil {
		return fmt.Errorf("config has no test_groups")
	}
	if len(c.Groups) > maxGroups {
		return fmt.Errorf("too many test groups: %d (max %d)", len(c.Groups), maxGroups)
	}
	for _, g := range c.Groups {
		if len(g.Hosts) > maxHostsPerGroup {
			return fmt.Errorf("group %q: too many hosts: %d (max %d)", g.Name, len(g.Hosts), maxHostsPerGroup)
		}
		for _, h := range g.Hosts {
			if err := c.validateHost(h); err != nil {
				return fmt.Errorf("group %q, host %q: %w", g.Name, h.Description, err)
			}
		}
	}
	return nil
}

func (c *Config) validateHost(h *Host) error {
	if h.IPv4 == "" && h.IPv6 == "" && h.Domain == "" {
		return fmt.Errorf("host must define at least one of IPv4, IPv6 or domain")
	}
	if h.Domain != "" && h.DNSDisableIPv4 && h.DNSDisableIPv6 {
		return fmt.Errorf("invalid configuration: domain test with both dns_disable_IPv4 and dns_disable_IPv6 set to true")
	}
	if h.PingCount != nil && *h.PingCount < 1 {
		return fmt.Errorf("ping_count must be >= 1")
	}
	if h.CustomDNSServer != "" {
		srv := h.CustomDNSServer
		if host, _, err := splitHostPort(srv); err == nil {
			srv = host
		}
		if _, err := netip.ParseAddr(srv); err != nil {
			return fmt.Errorf("custom_dns_server %q is not a valid IP address", h.CustomDNSServer)
		}
	}
	if h.IPv4 != "" {
		if _, err := expandIPSpec(h.IPv4, 4); err != nil {
			return fmt.Errorf("invalid IPv4 %q: %w", h.IPv4, err)
		}
	}
	if h.IPv6 != "" {
		if _, err := expandIPSpec(h.IPv6, 6); err != nil {
			return fmt.Errorf("invalid IPv6 %q: %w", h.IPv6, err)
		}
	}
	return nil
}
