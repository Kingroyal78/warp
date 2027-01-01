package socks

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxDatagram = 65535
	maxHeader   = 3 + 1 + 16 + 2 // RSV, FRAG, ATYP, IPv6, port

	maxSessions = 4096
	maxResolves = 64
	resolveTime = 5 * time.Second
	resolveTTL  = time.Minute
	maxResolved = 1024
)

var packetBufs = sync.Pool{New: func() any { b := make([]byte, maxHeader+maxDatagram); return &b }}

// udpRelay serves every association on one socket.
//
// Behind Docker's userland proxy all clients share the gateway IP, and a
// datagram does not say which association it belongs to. Sessions are therefore
// keyed by the client's full source address and live as long as its IP holds
// any association, rather than being tied to one that had to be guessed.
type udpRelay struct {
	conn    *net.UDPConn
	egress  Egress
	timeout time.Duration
	sem     chan struct{}

	mu       sync.Mutex
	refs     map[netip.Addr]int // open associations per client IP
	sessions map[netip.AddrPort]*udpSession

	dnsMu    sync.Mutex
	resolved map[string]resolvedAddr
}

type resolvedAddr struct {
	ip  netip.Addr
	exp time.Time
}

func newUDPRelay(conn *net.UDPConn, egress Egress, timeout time.Duration) *udpRelay {
	return &udpRelay{
		conn:     conn,
		egress:   egress,
		timeout:  timeout,
		sem:      make(chan struct{}, maxResolves),
		refs:     make(map[netip.Addr]int),
		sessions: make(map[netip.AddrPort]*udpSession),
		resolved: make(map[string]resolvedAddr),
	}
}

func (r *udpRelay) acquire(ip netip.Addr) {
	r.mu.Lock()
	r.refs[ip]++
	r.mu.Unlock()
}

func (r *udpRelay) release(ip netip.Addr) {
	var dead []*udpSession
	r.mu.Lock()
	if r.refs[ip]--; r.refs[ip] <= 0 {
		delete(r.refs, ip)
		for src, s := range r.sessions {
			if src.Addr() == ip {
				delete(r.sessions, src)
				dead = append(dead, s)
			}
		}
	}
	r.mu.Unlock()
	for _, s := range dead {
		s.close()
	}
}

func (r *udpRelay) close() {
	_ = r.conn.Close()
	r.mu.Lock()
	sessions := r.sessions
	r.sessions = make(map[netip.AddrPort]*udpSession)
	r.refs = make(map[netip.Addr]int)
	r.mu.Unlock()
	for _, s := range sessions {
		s.close()
	}
}

func (r *udpRelay) serve() error {
	buf := make([]byte, maxDatagram)
	for {
		n, src, err := r.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			continue // e.g. ICMP errors caused by an earlier reply
		}
		r.handle(netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), buf[:n])
	}
}

func (r *udpRelay) handle(src netip.AddrPort, pkt []byte) {
	// RSV(2) FRAG(1); fragmentation is optional in RFC 1928 and unused.
	if len(pkt) < 4 || pkt[2] != 0 {
		return
	}
	rd := bytes.NewReader(pkt[3:])
	dst, err := readAddr(rd)
	if err != nil || dst.port == 0 {
		return
	}
	payload := pkt[len(pkt)-rd.Len():]

	s := r.session(src)
	if s == nil {
		return
	}
	if dst.host != "" {
		dst.ip = r.cached(dst.host)
	}
	if dst.ip.IsValid() {
		s.send(netip.AddrPortFrom(dst.ip, dst.port), payload)
		return
	}

	// Resolve off the read loop; drop the datagram when too many are pending.
	select {
	case r.sem <- struct{}{}:
	default:
		return
	}
	payload = bytes.Clone(payload)
	go func() {
		defer func() { <-r.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), resolveTime)
		defer cancel()
		ip, err := r.egress.Resolve(ctx, dst.host)
		if err != nil {
			log.Printf("socks: udp resolve %s: %v", dst.host, err)
			return
		}
		r.remember(dst.host, ip)
		s.send(netip.AddrPortFrom(ip, dst.port), payload)
	}()
}

// session returns the session for src, or nil if src may not use the relay.
func (r *udpRelay) session(src netip.AddrPort) *udpSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.sessions[src]; s != nil {
		return s
	}
	if r.refs[src.Addr()] == 0 || len(r.sessions) >= maxSessions {
		return nil
	}
	s := &udpSession{relay: r, client: src}
	s.touch()
	s.idle = time.AfterFunc(r.timeout, s.expire)
	r.sessions[src] = s
	return s
}

func (r *udpRelay) cached(host string) netip.Addr {
	r.dnsMu.Lock()
	defer r.dnsMu.Unlock()
	if e, ok := r.resolved[host]; ok && time.Now().Before(e.exp) {
		return e.ip
	}
	return netip.Addr{}
}

func (r *udpRelay) remember(host string, ip netip.Addr) {
	r.dnsMu.Lock()
	defer r.dnsMu.Unlock()
	if len(r.resolved) >= maxResolved {
		clear(r.resolved)
	}
	r.resolved[host] = resolvedAddr{ip, time.Now().Add(resolveTTL)}
}

// udpSession is one client source address with its own egress sockets. They
// are unconnected, so peers can reach the client from any address (full cone).
type udpSession struct {
	relay  *udpRelay
	client netip.AddrPort
	last   atomic.Int64
	idle   *time.Timer

	mu     sync.Mutex
	closed bool
	conns  [2]net.PacketConn // IPv4, IPv6
}

func (s *udpSession) touch() { s.last.Store(time.Now().UnixNano()) }

func (s *udpSession) expire() {
	r := s.relay
	r.mu.Lock()
	if left := r.timeout - time.Since(time.Unix(0, s.last.Load())); left > 0 {
		s.idle.Reset(left)
		r.mu.Unlock()
		return
	}
	if r.sessions[s.client] == s {
		delete(r.sessions, s.client)
	}
	r.mu.Unlock()
	s.close()
}

func (s *udpSession) close() {
	s.idle.Stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, c := range s.conns {
		if c != nil {
			_ = c.Close()
		}
	}
}

func (s *udpSession) conn(v6 bool) (net.PacketConn, error) {
	i := 0
	if v6 {
		i = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if s.conns[i] == nil {
		c, err := s.relay.egress.ListenUDP(v6)
		if err != nil {
			return nil, err
		}
		s.conns[i] = c
		go s.receive(c)
	}
	return s.conns[i], nil
}

func (s *udpSession) send(dst netip.AddrPort, payload []byte) {
	s.touch()
	c, err := s.conn(dst.Addr().Is6())
	if err == nil {
		_, err = c.WriteTo(payload, net.UDPAddrFromAddrPort(dst))
	}
	if err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("socks: udp to %s: %v", dst, err)
	}
}

func (s *udpSession) receive(c net.PacketConn) {
	bp := packetBufs.Get().(*[]byte)
	defer packetBufs.Put(bp)
	buf := *bp
	for {
		// Leave headroom so the header can be written in front of the payload.
		n, from, err := c.ReadFrom(buf[maxHeader:])
		if err != nil {
			// Transient errors must not spin; a closed session ends the loop.
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		s.touch()
		var hdr [maxHeader]byte
		h := appendAddr(hdr[:3], ua.AddrPort())
		start := maxHeader - len(h)
		copy(buf[start:], h)
		_, _ = s.relay.conn.WriteToUDPAddrPort(buf[start:maxHeader+n], s.client)
	}
}
