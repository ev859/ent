// Copyright (c) 2026 Ewa Prycka
// SPDX-License-Identifier: MIT
//
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENCE file in the root directory of this source tree.

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/icmp"
)

// ---------------------------------------------------------------------------
// global ICMP packet rate limiter (token bucket, refilled continuously)
// ---------------------------------------------------------------------------

type rateLimiter struct {
	tokens chan struct{}
}

func newRateLimiter(packetsPerSecond int) *rateLimiter {
	if packetsPerSecond < 1 {
		packetsPerSecond = 1
	}
	l := &rateLimiter{tokens: make(chan struct{}, packetsPerSecond)}
	for i := 0; i < packetsPerSecond; i++ {
		l.tokens <- struct{}{}
	}
	interval := time.Second / time.Duration(packetsPerSecond)
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	go func() {
		for range time.Tick(interval) {
			select {
			case l.tokens <- struct{}{}:
			default: // bucket full
			}
		}
	}()
	return l
}

func (l *rateLimiter) wait() { <-l.tokens }

// ---------------------------------------------------------------------------
// ICMP echo (ping)
// ---------------------------------------------------------------------------

// ICMP echo message types. Defined here locally so that the only non
// standard-library import stays golang.org/x/net/icmp (the x/net/ipv4 and
// x/net/ipv6 packages would only be needed for these constants).
const (
	icmp4EchoRequest byte = 8
	icmp4EchoReply   byte = 0
	icmp6EchoRequest byte = 128
	icmp6EchoReply   byte = 129
)

// echoRequest builds an ICMP echo request packet. On datagram ("udp") ping
// sockets the kernel rewrites the ID and recomputes the checksum; on raw IP
// sockets the kernel completes the checksum with the pseudo header. A correct
// checksum over the ICMP payload is provided either way.
func echoRequest(reqType byte, id, seq int, data []byte) []byte {
	b := make([]byte, 8+len(data))
	b[0] = reqType
	binary.BigEndian.PutUint16(b[4:], uint16(id))
	binary.BigEndian.PutUint16(b[6:], uint16(seq))
	copy(b[8:], data)
	binary.BigEndian.PutUint16(b[2:], checksum(b))
	return b
}

// checksum computes the standard 16-bit one's complement ICMP checksum.
func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

// matchEchoReply inspects a raw ICMP buffer and reports the echo ID and
// sequence number when the buffer is an echo reply of the given type.
func matchEchoReply(b []byte, replyType byte) (id, seq int, ok bool) {
	if len(b) < 8 || b[0] != replyType {
		return 0, 0, false
	}
	return int(binary.BigEndian.Uint16(b[4:6])), int(binary.BigEndian.Uint16(b[6:8])), true
}

type pingStats struct {
	sent int
	recv int
	rtts []float64 // round trip times in milliseconds
	errs []string  // unique OS/network error messages (socket, sendto, ...)
}

// addErr records an error message once, up to a small bound.
func (s *pingStats) addErr(msg string) {
	for _, e := range s.errs {
		if e == msg {
			return
		}
	}
	if len(s.errs) < 4 {
		s.errs = append(s.errs, msg)
	}
}

const pingReplyWindow = 2 * time.Second

// openListener opens an ICMP listener. Datagram ("udp") sockets are tried
// first (unprivileged ping sockets); raw sockets are used as a fallback
// (requires CAP_NET_RAW / root).
func openListener(fam int) (c *icmp.PacketConn, raw bool, err error) {
	if fam == 4 {
		if conn, e := icmp.ListenPacket("udp4", "0.0.0.0"); e == nil {
			return conn, false, nil
		}
		conn, e := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
		return conn, true, e
	}
	if conn, e := icmp.ListenPacket("udp6", "::"); e == nil {
		return conn, false, nil
	}
	conn, e := icmp.ListenPacket("ip6:ipv6-icmp", "::")
	return conn, true, e
}

// runPing sends count ICMP echo requests to target and collects replies.
// Each test uses its own socket and its own echo ID so concurrent tests
// never confuse each other's replies. interval is the minimum time between
// successive pings of this test (default_test_ping_interval_ms); the
// global rate limiter additionally paces all tests together.
func runPing(target netip.Addr, count, id int, lim *rateLimiter, interval time.Duration) pingStats {
	fam := 6
	if target.Is4() {
		fam = 4
	}
	conn, raw, err := openListener(fam)
	if err != nil {
		st := pingStats{sent: count}
		st.addErr(fmt.Sprintf("cannot open ICMP socket: %v", err))
		return st
	}
	defer conn.Close()

	reqType, repType := icmp6EchoRequest, icmp6EchoReply
	if fam == 4 {
		reqType, repType = icmp4EchoRequest, icmp4EchoReply
	}

	// On datagram ping sockets the kernel rewrites the echo ID of outgoing
	// requests to the socket's local port and echoes that value back, so
	// replies must be matched against it rather than the requested ID.
	matchID := id
	if !raw {
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			matchID = ua.Port
		}
	}

	var (
		mu     sync.Mutex
		st     pingStats
		sendAt = make(map[int]time.Time, count)
		recvAt = make(map[int]time.Time, count)
		done   = make(chan struct{})
	)

	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, src, rerr := conn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			rid, seq, ok := matchEchoReply(buf[:n], repType)
			if !ok || rid != matchID || seq < 0 || seq >= count {
				continue
			}
			if srcAddr(src) != target {
				continue
			}
			mu.Lock()
			if _, dup := recvAt[seq]; !dup {
				recvAt[seq] = time.Now()
			}
			mu.Unlock()
		}
	}()

	payload := []byte("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMN")

	start := time.Now()
	for seq := 0; seq < count; seq++ {
		if d := time.Duration(seq)*interval - time.Since(start); d > 0 {
			time.Sleep(d)
		}
		lim.wait()
		wb := echoRequest(reqType, id, seq, payload)
		mu.Lock()
		sendAt[seq] = time.Now()
		mu.Unlock()

		var dst net.Addr = &net.UDPAddr{IP: target.AsSlice()}
		if raw {
			dst = &net.IPAddr{IP: net.IP(target.AsSlice())}
		}
		if _, werr := conn.WriteTo(wb, dst); werr != nil {
			mu.Lock()
			delete(sendAt, seq)
			st.addErr(fmt.Sprintf("send failed: %v", werr))
			mu.Unlock()
		}
	}

	conn.SetReadDeadline(time.Now().Add(pingReplyWindow))
	select {
	case <-done:
	case <-time.After(pingReplyWindow + time.Second):
	}
	mu.Lock()
	st.sent = len(sendAt)
	st.recv = len(recvAt)
	st.rtts = make([]float64, 0, len(recvAt))
	for seq, s := range sendAt {
		if r, ok := recvAt[seq]; ok {
			st.rtts = append(st.rtts, float64(r.Sub(s).Microseconds())/1000.0)
		}
	}
	mu.Unlock()
	return st
}

// srcAddr extracts a normalized netip.Addr from a ReadFrom source address.
func srcAddr(a net.Addr) netip.Addr {
	var b net.IP
	switch v := a.(type) {
	case *net.UDPAddr:
		b = v.IP
	case *net.IPAddr:
		b = v.IP
	default:
		return netip.Addr{}
	}
	addr, err := netip.ParseAddr(b.String())
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}
