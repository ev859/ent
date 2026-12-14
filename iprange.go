// Copyright (c) 2026 Ewa Prycka
// SPDX-License-Identifier: MIT
//
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENCE file in the root directory of this source tree.

package main

import (
	"fmt"
	"math/bits"
	"net/netip"
	"strconv"
	"strings"
)

// expandIPSpec expands a single address, a range or a CIDR prefix into the
// list of addresses it covers. wantFamily is 4 or 6.
//
// Supported forms:
//
//	1.1.1.1                     single address
//	127.0.0.1-10                suffix range: 127.0.0.1 - 127.0.0.10
//	1.1.1.200-1.1.2.7           full range
//	127.0.0.0/30                CIDR prefix
//	2606:4700:4700::1100-1111   IPv6 suffix range (hex hextet)
//	2001:db8::1:fff0-2001:...   full IPv6 range
//	2001:db8::/126              IPv6 CIDR prefix
//
// A range or prefix containing more than maxIPsPerAddressRange addresses is
// an error.
func expandIPSpec(spec string, wantFamily int) ([]netip.Addr, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty address")
	}
	if strings.Contains(spec, "/") {
		return expandPrefix(spec, wantFamily)
	}
	if i := strings.Index(spec, "-"); i >= 0 {
		return expandRange(spec[:i], spec[i+1:], wantFamily)
	}
	addr, err := parseAddr(spec)
	if err != nil {
		return nil, err
	}
	if err := checkFamily(addr, wantFamily); err != nil {
		return nil, err
	}
	return []netip.Addr{addr}, nil
}

func parseAddr(s string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

func checkFamily(a netip.Addr, wantFamily int) error {
	if wantFamily == 4 && !a.Is4() {
		return fmt.Errorf("%s is not an IPv4 address", a)
	}
	if wantFamily == 6 && !(a.Is6() && !a.Is4()) {
		return fmt.Errorf("%s is not an IPv6 address", a)
	}
	return nil
}

func countCheck(n int, what string) error {
	if n > maxIPsPerAddressRange {
		return fmt.Errorf("%s contains %d addresses (max %d)", what, n, maxIPsPerAddressRange)
	}
	if n < 1 {
		return fmt.Errorf("%s is empty", what)
	}
	return nil
}

func expandPrefix(spec string, wantFamily int) ([]netip.Addr, error) {
	p, err := netip.ParsePrefix(spec)
	if err != nil {
		return nil, err
	}
	base := p.Masked().Addr().Unmap()
	if err := checkFamily(base, wantFamily); err != nil {
		return nil, err
	}
	size := 128
	if base.Is4() {
		size = 32
	}
	hostBits := size - p.Bits()
	if hostBits > 20 { // fast bail out before shifting
		return nil, fmt.Errorf("prefix %s contains more than %d addresses", spec, maxIPsPerAddressRange)
	}
	n := 1 << hostBits
	if err := countCheck(n, "prefix "+spec); err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, n)
	for a := base; len(out) < n; a = a.Next() {
		out = append(out, a)
	}
	return out, nil
}

func expandRange(startStr, endStr string, wantFamily int) ([]netip.Addr, error) {
	start, err := parseAddr(startStr)
	if err != nil {
		return nil, fmt.Errorf("bad range start %q: %w", startStr, err)
	}
	if err := checkFamily(start, wantFamily); err != nil {
		return nil, err
	}
	var end netip.Addr
	if strings.ContainsAny(endStr, ".:") {
		end, err = parseAddr(endStr) // full address on the right hand side
		if err != nil {
			return nil, fmt.Errorf("bad range end %q: %w", endStr, err)
		}
	} else if start.Is4() {
		v, perr := strconv.ParseUint(endStr, 10, 8)
		if perr != nil {
			return nil, fmt.Errorf("bad IPv4 range suffix %q: %w", endStr, perr)
		}
		b := start.As4()
		b[3] = byte(v)
		end = netip.AddrFrom4(b)
	} else {
		v, perr := strconv.ParseUint(endStr, 16, 16)
		if perr != nil {
			return nil, fmt.Errorf("bad IPv6 range suffix %q: %w", endStr, perr)
		}
		b := start.As16()
		b[14] = byte(v >> 8)
		b[15] = byte(v)
		end = netip.AddrFrom16(b)
	}
	if err := checkFamily(end, wantFamily); err != nil {
		return nil, err
	}
	if end.Less(start) {
		return nil, fmt.Errorf("range end %s is before start %s", end, start)
	}
	// count = end - start + 1 using 128-bit arithmetic
	s := start.As16()
	e := end.As16()
	var sHi, sLo, eHi, eLo uint64
	for i := 0; i < 8; i++ {
		sHi = sHi<<8 | uint64(s[i])
		sLo = sLo<<8 | uint64(s[8+i])
		eHi = eHi<<8 | uint64(e[i])
		eLo = eLo<<8 | uint64(e[8+i])
	}
	lo, borrow := bits.Sub64(eLo, sLo, 0)
	hi, borrow := bits.Sub64(eHi, sHi, borrow)
	if borrow != 0 {
		return nil, fmt.Errorf("range end %s is before start %s", end, start)
	}
	if hi != 0 || lo == ^uint64(0) || lo+1 > maxIPsPerAddressRange {
		return nil, fmt.Errorf("range %s-%s contains more than %d addresses", start, end, maxIPsPerAddressRange)
	}
	n := int(lo) + 1
	out := make([]netip.Addr, 0, n)
	for a := start; len(out) < n; a = a.Next() {
		out = append(out, a)
	}
	return out, nil
}
