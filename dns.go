// Copyright (c) 2026 Ewa Prycka
// SPDX-License-Identifier: MIT
//
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENCE file in the root directory of this source tree.

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"time"
)

// splitHostPort wraps net.SplitHostPort but tolerates inputs without a port.
func splitHostPort(s string) (host, port string, err error) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return "", "", err
	}
	return h, p, nil
}

// dnsResult holds one address-family lookup for a domain.
type dnsResult struct {
	addrs   []netip.Addr
	tookMs  float64
	failed  bool
	retries int // number of failed retry attempts
	errStr  string
}

// dnsResolver resolves a domain for both address families (in parallel).
type dnsResolver struct {
	server     string // custom DNS server, "" = system resolver
	timeout    time.Duration
	maxRetries int
}

func newDNSResolver(server string, timeoutMs, retries int) *dnsResolver {
	if timeoutMs < 1 {
		timeoutMs = 1
	}
	if retries < 0 {
		retries = 0
	}
	return &dnsResolver{server: server, timeout: time.Duration(timeoutMs) * time.Millisecond, maxRetries: retries}
}

func (r *dnsResolver) resolver() *net.Resolver {
	if r.server == "" {
		return net.DefaultResolver
	}
	host, port, err := splitHostPort(r.server)
	if err != nil {
		host, port = r.server, "53"
	}
	srv := net.JoinHostPort(host, port)
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: r.timeout}
			return d.DialContext(ctx, "udp", srv)
		},
	}
}

// resolveDomain resolves domain for the requested families concurrently.
func (r *dnsResolver) resolveDomain(ctx context.Context, domain string, want4, want6 bool) (v4, v6 dnsResult) {
	ch4 := make(chan dnsResult, 1)
	ch6 := make(chan dnsResult, 1)
	n := 0
	if want4 {
		n++
		go func() { ch4 <- r.lookup(ctx, "ip4", 4, domain) }()
	}
	if want6 {
		n++
		go func() { ch6 <- r.lookup(ctx, "ip6", 6, domain) }()
	}
	for i := 0; i < n; i++ {
		select {
		case v4 = <-ch4:
		case v6 = <-ch6:
		}
	}
	return v4, v6
}

func (r *dnsResolver) lookup(ctx context.Context, netStr string, fam int, domain string) dnsResult {
	res := r.resolver()
	start := time.Now()
	var lastErr error
	for attempt := 0; attempt <= r.maxRetries; attempt++ {
		actx, cancel := context.WithTimeout(ctx, r.timeout)
		ips, err := res.LookupNetIP(actx, netStr, domain)
		cancel()
		if err == nil {
			sort.Slice(ips, func(i, j int) bool { return ips[i].Compare(ips[j]) < 0 })
			out := make([]netip.Addr, 0, len(ips))
			for _, ip := range ips {
				ip = ip.Unmap()
				if (fam == 4 && ip.Is4()) || (fam == 6 && ip.Is6() && !ip.Is4()) {
					out = append(out, ip)
				}
			}
			return dnsResult{
				addrs:   out,
				tookMs:  float64(time.Since(start).Microseconds()) / 1000.0,
				failed:  len(out) == 0,
				retries: attempt,
			}
		}
		lastErr = err
	}
	return dnsResult{
		failed:  true,
		tookMs:  float64(time.Since(start).Microseconds()) / 1000.0,
		retries: r.maxRetries,
		errStr:  fmt.Sprint(lastErr),
	}
}
