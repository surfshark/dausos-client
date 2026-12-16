// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package mtuprobe

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/surfshark/dausos-core/log"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

const (
	icmpHeaderLen  = 8
	icmpv4Overhead = ipv4.HeaderLen + icmpHeaderLen
	cacheWarmSeq   = 0
	runIdLen       = 8
)

type probe struct {
	conn                   net.PacketConn // ICMP socket with DF set
	dst                    net.Addr       // probe destination (IPv4)
	dstIP                  net.IP         // destination IP, used to match replies
	candidates             []int          // MTU candidates, sorted largest-first
	sendInterval           time.Duration  // timeout between sends
	deadline               time.Time
	timeoutAfterFirstReply time.Duration

	runID      [8]byte
	mu         sync.Mutex
	replied    map[int]struct{}
	sendFailed map[int]struct{}
	sendsDone  bool

	finished   chan struct{}
	finishOnce sync.Once
}

func DiscoverMTU(ip string, opts *Options) (int, error) {
	if opts == nil {
		opts = &Options{}
	}
	opts.applyDefaults()

	if err := opts.validate(); err != nil {
		return 0, err
	}

	ipV4 := net.ParseIP(ip).To4()
	if ipV4 == nil {
		return 0, fmt.Errorf("mtuprobe: %q is not an IPv4 address", ip)
	}

	candidates := getCandidates(opts.Min, opts.Max, opts.Alignment)

	log.Debug(
		fmt.Sprintf(
			"mtuprobe: probing %s with %d candidates in [%d..%d], timeout=%s",
			ipV4,
			len(candidates),
			opts.Min,
			opts.Max,
			opts.Timeout,
		),
	)

	best, err := probeMtu(
		ipV4,
		candidates,
		opts.Timeout,
		opts.TimeoutAfterFirstReply,
		opts.SendInterval,
		opts.ConnCB,
	)
	if err != nil {
		return 0, fmt.Errorf("mtuprobe: probe %s: %w", ipV4, err)
	}

	if best == 0 {
		return 0, errors.New("mtuprobe: no probe succeeded")
	}

	return best, nil
}

// getCandidates returns all MTU candidates between min and max in descending order.
// The list always contains min and max, plus every multiple of align that falls within [min, max].
func getCandidates(min, max, step int) []int {
	first := ((min + step - 1) / step) * step
	last := (max / step) * step

	var out []int

	if last != max {
		out = append(out, max)
	}

	for s := last; s >= first; s -= step {
		out = append(out, s)
	}

	if n := len(out); n == 0 || out[n-1] != min {
		out = append(out, min)
	}

	return out
}

func probeMtu(
	ip net.IP,
	candidates []int,
	timeout, timeoutAfterFirstReply, sendInterval time.Duration,
	connCB func(fd int) bool,
) (int, error) {
	conn, err := newICMPConn(ip, connCB)
	if err != nil {
		return 0, err
	}

	defer func() {
		_ = conn.Close()
	}()

	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)

	p := &probe{
		conn:                   conn,
		dst:                    newProbeAddr(ip),
		dstIP:                  ip,
		candidates:             candidates,
		sendInterval:           sendInterval,
		deadline:               deadline,
		timeoutAfterFirstReply: timeoutAfterFirstReply,
		replied:                make(map[int]struct{}, len(candidates)),
		sendFailed:             make(map[int]struct{}, len(candidates)),
		finished:               make(chan struct{}),
	}

	if _, err := rand.Read(p.runID[:]); err != nil {
		return 0, err
	}

	return p.run(), nil
}

// run launches the receiver, sends the candidates, then
// waits for the receiver to finish before reporting the best MTU.
// The receiver runs concurrently to the sender.
func (p *probe) run() int {
	recvDone := make(chan struct{})

	go func() {
		defer close(recvDone)
		p.receive()
	}()

	p.send()
	<-recvDone

	best := p.best()

	log.Debug(fmt.Sprintf("mtuprobe: finished, best=%d", best))

	return best
}

// send transmits each candidate largest-first, pacing each packet by sendInterval.
func (p *probe) send() {
	sent, failed := 0, 0

	defer func() {
		p.markSendsDone()

		log.Debug(fmt.Sprintf("mtuprobe: send done: sent=%d send-failed=%d", sent, failed))

		if p.shouldStop() {
			p.finish()
		}
	}()

	p.warmPMTUCache()

	for _, mtu := range p.candidates {
		b, err := echoRequest(mtu, mtu-icmpv4Overhead, p.runID)
		if err != nil {
			continue
		}

		if _, err := p.conn.WriteTo(b, p.dst); err != nil {
			p.markSendFailed(mtu)
			failed++
			continue
		}

		sent++

		select {
		case <-p.finished:
			return
		case <-time.After(p.sendInterval):
		}
	}
}

func (p *probe) receive() {
	// maxMtu + room for IP options
	buf := make([]byte, 1600)

	for {
		if time.Now().After(p.deadline) {
			return
		}

		n, from, err := p.conn.ReadFrom(buf)
		if err != nil {
			if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
				return
			}

			log.Debug(fmt.Sprintf("mtuprobe: read error: %v", err))
			continue
		}

		if ip := sourceIP(from); ip == nil || !ip.Equal(p.dstIP) {
			continue
		}

		seq, ok := parseEchoReply(buf[:n], p.runID)
		if !ok {
			continue
		}

		if seq == cacheWarmSeq {
			continue
		}

		fresh, first := p.markReplied(seq)
		if !fresh {
			continue
		}

		if first {
			p.shortenDeadlineAfterFirstReply()
		}

		log.Debug(fmt.Sprintf("mtuprobe: reply: mtu=%d", seq))

		if p.shouldStop() {
			p.finish()
			return
		}
	}
}

// Shorten deadline after first reply (never past original timeout).
func (p *probe) shortenDeadlineAfterFirstReply() {
	p.mu.Lock()
	defer p.mu.Unlock()

	select {
	case <-p.finished:
		return
	default:
	}

	newDeadline := time.Now().Add(p.timeoutAfterFirstReply)
	if newDeadline.After(p.deadline) {
		return
	}

	p.deadline = newDeadline
	_ = p.conn.SetDeadline(newDeadline)
}

func (p *probe) best() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	best := 0
	for _, s := range p.candidates {
		if _, ok := p.replied[s]; ok && s > best {
			best = s
		}
	}

	return best
}

// echoRequest marshals an ICMP echo request whose sequence number encodes the
// probed MTU, so replies can be mapped back to a candidate.
func echoRequest(mtu, payloadLen int, runId [8]byte) ([]byte, error) {
	data := make([]byte, payloadLen)
	copy(data[:runIdLen], runId[:])

	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{Seq: mtu & 0xffff, Data: data},
	}

	return msg.Marshal(nil)
}

// parseEchoReply returns the sequence number of an ICMP echo reply, stripping a
// leading IPv4 header when the platform includes one. ok is false for anything
// that is not an echo reply.
func parseEchoReply(data []byte, runId [8]byte) (seq int, ok bool) {
	if len(data) >= ipv4.HeaderLen && data[0]>>4 == 4 {
		if ihl := int(data[0]&0x0f) * 4; ihl >= ipv4.HeaderLen && len(data) > ihl {
			data = data[ihl:]
		}
	}

	m, err := icmp.ParseMessage(1, data)
	if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
		return 0, false
	}

	echo, ok := m.Body.(*icmp.Echo)
	if !ok {
		return 0, false
	}

	if len(echo.Data) < runIdLen || !bytes.Equal(echo.Data[:runIdLen], runId[:]) {
		return 0, false
	}

	return echo.Seq, true
}

func (p *probe) shouldStop() bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	best := 0
	for _, s := range p.candidates {
		if _, ok := p.replied[s]; ok && s > best {
			best = s
		}
	}

	if best == 0 {
		if !p.sendsDone {
			return false
		}

		for _, s := range p.candidates {
			_, replied := p.replied[s]
			_, failed := p.sendFailed[s]
			if !replied && !failed {
				return false
			}
		}

		return true
	}

	// Got a reply: stop if every larger MTU failed to send.
	for _, s := range p.candidates {
		if s > best {
			if _, ok := p.sendFailed[s]; !ok {
				return false
			}
		}
	}

	return true
}

func (p *probe) finish() {
	p.finishOnce.Do(func() {
		p.mu.Lock()
		defer p.mu.Unlock()

		close(p.finished)
		_ = p.conn.SetDeadline(time.Now())
	})
}

func (p *probe) markReplied(seq int) (fresh, first bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if _, ok := p.replied[seq]; ok {
		return false, false
	}
	p.replied[seq] = struct{}{}

	return true, len(p.replied) == 1
}

func (p *probe) markSendFailed(mtu int) {
	p.mu.Lock()
	p.sendFailed[mtu] = struct{}{}
	p.mu.Unlock()
}

func (p *probe) markSendsDone() {
	p.mu.Lock()
	p.sendsDone = true
	p.mu.Unlock()
}
