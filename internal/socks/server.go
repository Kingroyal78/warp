// Package socks is a small SOCKS5 server (RFC 1928/1929) with CONNECT and
// UDP ASSOCIATE. TCP and UDP share one fixed port so it can be published from
// a container.
package socks

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	version5 = 0x05

	methodNone     = 0x00
	methodPassword = 0x02
	methodReject   = 0xff

	cmdConnect   = 0x01
	cmdAssociate = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repOK              = 0x00
	repFailure         = 0x01
	repHostUnreachable = 0x04
	repRefused         = 0x05
	repCmdUnsupported  = 0x07
	repAtypUnsupported = 0x08

	handshakeTimeout = 10 * time.Second
	dialTimeout      = 15 * time.Second
	// halfCloseIdle bounds how long one direction may stay silent once the
	// other one has finished.
	halfCloseIdle = 2 * time.Minute
)

// Egress is the network that proxied traffic leaves through.
type Egress interface {
	DialTCP(ctx context.Context, hostport string) (net.Conn, error)
	// ListenUDP opens an unconnected socket for IPv4 or IPv6 destinations.
	ListenUDP(v6 bool) (net.PacketConn, error)
	Resolve(ctx context.Context, host string) (netip.Addr, error)
}

type Config struct {
	Listen   string // TCP and UDP listen address
	Username string // empty disables authentication
	Password string
	// Advertise is the address UDP ASSOCIATE replies with. The zero value
	// replies with the unspecified address, which clients replace with the
	// address of the proxy itself.
	Advertise  netip.AddrPort
	UDPTimeout time.Duration
	Egress     Egress
}

type Server struct {
	cfg   Config
	tcp   net.Listener
	relay *udpRelay
}

// Listen binds both sockets. Call Serve to start handling clients.
func Listen(cfg Config) (*Server, error) {
	l, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	// Reuse the port TCP got, so that port 0 works too.
	host, _, _ := net.SplitHostPort(cfg.Listen)
	port := l.Addr().(*net.TCPAddr).Port
	pc, err := net.ListenPacket("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		_ = l.Close()
		return nil, err
	}
	conn := pc.(*net.UDPConn)
	// Best effort: the kernel caps this at net.core.{r,w}mem_max.
	_ = conn.SetReadBuffer(4 << 20)
	_ = conn.SetWriteBuffer(4 << 20)
	return &Server{cfg: cfg, tcp: l, relay: newUDPRelay(conn, cfg.Egress, cfg.UDPTimeout)}, nil
}

func (s *Server) Addr() netip.AddrPort {
	return s.tcp.Addr().(*net.TCPAddr).AddrPort()
}

// Serve blocks until ctx is done or a listener fails.
func (s *Server) Serve(ctx context.Context) error {
	errc := make(chan error, 2)
	go func() { errc <- s.relay.serve() }()
	go func() { errc <- s.serveTCP(ctx) }()

	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	_ = s.tcp.Close()
	s.relay.close()
	return err
}

func (s *Server) serveTCP(ctx context.Context) error {
	for {
		c, err := s.tcp.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Usually out of file descriptors: back off instead of exiting.
			log.Printf("socks: accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go func() {
			defer c.Close()
			if err := s.handle(ctx, c); err != nil {
				log.Printf("socks: %s: %v", c.RemoteAddr(), err)
			}
		}()
	}
}

func (s *Server) handle(ctx context.Context, c net.Conn) error {
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := s.negotiate(c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil // port probe
		}
		return fmt.Errorf("handshake: %w", err)
	}

	var hdr [3]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return fmt.Errorf("request: %w", err)
	}
	if hdr[0] != version5 {
		return fmt.Errorf("request: bad version %d", hdr[0])
	}
	dst, err := readAddr(c)
	if err != nil {
		if errors.Is(err, errAddrType) {
			_ = reply(c, repAtypUnsupported, netip.AddrPort{})
		}
		return fmt.Errorf("request: %w", err)
	}

	switch hdr[1] {
	case cmdConnect:
		return s.connect(ctx, c, dst)
	case cmdAssociate:
		return s.associate(c)
	default:
		return reply(c, repCmdUnsupported, netip.AddrPort{})
	}
}

func (s *Server) negotiate(c net.Conn) error {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != version5 {
		return fmt.Errorf("not SOCKS5 (version %d)", hdr[0])
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}

	want := byte(methodNone)
	if s.cfg.Username != "" {
		want = methodPassword
	}
	if !strings.Contains(string(methods), string([]byte{want})) {
		_, _ = c.Write([]byte{version5, methodReject})
		return errors.New("client offers no acceptable auth method")
	}
	if _, err := c.Write([]byte{version5, want}); err != nil {
		return err
	}
	if want == methodNone {
		return nil
	}

	var ver [1]byte
	if _, err := io.ReadFull(c, ver[:]); err != nil {
		return err
	}
	user, err := readString(c)
	if err != nil {
		return err
	}
	pass, err := readString(c)
	if err != nil {
		return err
	}
	ok := subtle.ConstantTimeCompare(user, []byte(s.cfg.Username)) &
		subtle.ConstantTimeCompare(pass, []byte(s.cfg.Password))
	if ok != 1 {
		_, _ = c.Write([]byte{0x01, 0x01})
		return errors.New("wrong username or password")
	}
	_, err = c.Write([]byte{0x01, 0x00})
	return err
}

func (s *Server) connect(ctx context.Context, c net.Conn, dst addr) error {
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	up, err := s.cfg.Egress.DialTCP(dctx, dst.String())
	cancel()
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	if err != nil {
		_ = reply(c, replyCode(err), netip.AddrPort{})
		return fmt.Errorf("connect %s: %w", dst, err)
	}
	defer up.Close()
	if err := reply(c, repOK, netip.AddrPort{}); err != nil {
		return err
	}
	_ = c.SetDeadline(time.Time{})
	pipe(c, up)
	return nil
}

func (s *Server) associate(c net.Conn) error {
	client := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	// Register before replying: the client may send right after the reply.
	s.relay.acquire(client)
	defer s.relay.release(client)

	bind := s.cfg.Advertise
	if !bind.IsValid() {
		ip := netip.IPv4Unspecified()
		if client.Is6() {
			ip = netip.IPv6Unspecified()
		}
		bind = netip.AddrPortFrom(ip, s.Addr().Port())
	}
	if err := reply(c, repOK, bind); err != nil {
		return err
	}
	// The association lives as long as this connection. Dead peers are
	// detected by TCP keepalive, which net.Listen enables by default.
	_ = c.SetDeadline(time.Time{})
	_, _ = io.Copy(io.Discard, c)
	return nil
}

func replyCode(err error) byte {
	var dns *net.DNSError
	switch {
	case errors.As(err, &dns), errors.Is(err, context.DeadlineExceeded):
		return repHostUnreachable
	case strings.Contains(err.Error(), "refused"):
		return repRefused // gVisor does not expose syscall.ECONNREFUSED
	}
	return repFailure
}

func reply(w io.Writer, code byte, bind netip.AddrPort) error {
	if !bind.IsValid() {
		bind = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	}
	_, err := w.Write(appendAddr([]byte{version5, code, 0}, bind))
	return err
}

// addr is a SOCKS5 address: either ip or host is set.
type addr struct {
	ip   netip.Addr
	host string
	port uint16
}

func (a addr) String() string {
	host := a.host
	if host == "" {
		host = a.ip.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(int(a.port)))
}

var errAddrType = errors.New("unsupported address type")

func readAddr(r io.Reader) (addr, error) {
	var a addr
	var typ [1]byte
	if _, err := io.ReadFull(r, typ[:]); err != nil {
		return a, err
	}
	switch typ[0] {
	case atypIPv4, atypIPv6:
		b := make([]byte, 4)
		if typ[0] == atypIPv6 {
			b = make([]byte, 16)
		}
		if _, err := io.ReadFull(r, b); err != nil {
			return a, err
		}
		ip, _ := netip.AddrFromSlice(b)
		a.ip = ip.Unmap()
	case atypDomain:
		b, err := readString(r)
		if err != nil {
			return a, err
		}
		if len(b) == 0 {
			return a, errors.New("empty host name")
		}
		// Some clients send IP literals as host names.
		if ip, err := netip.ParseAddr(string(b)); err == nil {
			a.ip = ip.Unmap()
		} else {
			a.host = string(b)
		}
	default:
		return a, errAddrType
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return a, err
	}
	a.port = binary.BigEndian.Uint16(port[:])
	return a, nil
}

func readString(r io.Reader) ([]byte, error) {
	var n [1]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, n[0])
	_, err := io.ReadFull(r, b)
	return b, err
}

func appendAddr(b []byte, ap netip.AddrPort) []byte {
	ip := ap.Addr().Unmap()
	if ip.Is4() {
		b = append(b, atypIPv4)
	} else {
		b = append(b, atypIPv6)
	}
	b = append(b, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

var copyBufs = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

// pipe relays both directions, passing half-closes through.
func pipe(a, b net.Conn) {
	var half atomic.Bool
	var wg sync.WaitGroup
	relay := func(dst, src net.Conn) {
		defer wg.Done()
		if err := copyConn(dst, src, &half); err != nil {
			_ = a.Close()
			_ = b.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		half.Store(true)
		_ = dst.SetReadDeadline(time.Now().Add(halfCloseIdle))
	}
	wg.Add(2)
	go relay(a, b)
	relay(b, a)
	wg.Wait()
}

func copyConn(dst, src net.Conn, half *atomic.Bool) error {
	bp := copyBufs.Get().(*[]byte)
	defer copyBufs.Put(bp)
	for {
		if half.Load() {
			_ = src.SetReadDeadline(time.Now().Add(halfCloseIdle))
		}
		n, err := src.Read(*bp)
		if n > 0 {
			if _, werr := dst.Write((*bp)[:n]); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
