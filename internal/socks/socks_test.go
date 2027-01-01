package socks

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// direct is an Egress that uses the host network.
type direct struct{}

func (direct) DialTCP(ctx context.Context, hostport string) (net.Conn, error) {
	return new(net.Dialer).DialContext(ctx, "tcp", hostport)
}

func (direct) ListenUDP(v6 bool) (net.PacketConn, error) {
	if v6 {
		return net.ListenPacket("udp6", "[::1]:0")
	}
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

func (direct) Resolve(_ context.Context, host string) (netip.Addr, error) {
	if host == "echo.test" {
		return netip.MustParseAddr("127.0.0.1"), nil
	}
	return netip.Addr{}, errors.New("unknown host")
}

func start(t *testing.T, cfg Config) *Server {
	t.Helper()
	cfg.Listen, cfg.Egress = "127.0.0.1:0", direct{}
	if cfg.UDPTimeout == 0 {
		cfg.UDPTimeout = time.Minute
	}
	s, err := Listen(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return s
}

func echoTCP(t *testing.T, listen string) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", listen)
	if err != nil {
		t.Skipf("listen %s: %v", listen, err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				// Answer only after EOF, which proves half-close works.
				b, _ := io.ReadAll(c)
				_, _ = c.Write(b)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort()
}

func echoUDP(t *testing.T, listen string) netip.AddrPort {
	t.Helper()
	c, err := net.ListenPacket("udp", listen)
	if err != nil {
		t.Skipf("listen %s: %v", listen, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	go func() {
		b := make([]byte, maxDatagram)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = c.WriteTo(b[:n], from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	must(t, err)
	return b
}

// dial connects to the proxy and negotiates "no authentication".
func dial(t *testing.T, s *Server) *net.TCPConn {
	t.Helper()
	c, err := net.Dial("tcp", s.Addr().String())
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = c.Write([]byte{5, 1, methodNone})
	must(t, err)
	if got := read(t, c, 2); got[1] != methodNone {
		t.Fatalf("method %x", got)
	}
	return c.(*net.TCPConn)
}

func request(t *testing.T, c net.Conn, cmd byte, dst []byte) (byte, addr) {
	t.Helper()
	_, err := c.Write(append([]byte{5, cmd, 0}, dst...))
	must(t, err)
	hdr := read(t, c, 3)
	bind, err := readAddr(c)
	must(t, err)
	return hdr[1], bind
}

func domain(host string, port uint16) []byte {
	b := append([]byte{atypDomain, byte(len(host))}, host...)
	return append(b, byte(port>>8), byte(port))
}

func TestConnect(t *testing.T) {
	t.Parallel()
	s := start(t, Config{})
	v4, v6 := echoTCP(t, "127.0.0.1:0"), netip.AddrPort{}
	if l, err := net.Listen("tcp", "[::1]:0"); err == nil {
		_ = l.Close()
		v6 = echoTCP(t, "[::1]:0")
	}
	cases := map[string][]byte{
		"ipv4":       appendAddr(nil, v4),
		"domain":     domain("localhost", v4.Port()),
		"ip literal": domain("127.0.0.1", v4.Port()),
	}
	if v6.IsValid() {
		cases["ipv6"] = appendAddr(nil, v6)
	}
	for name, dst := range cases {
		t.Run(name, func(t *testing.T) {
			c := dial(t, s)
			if code, _ := request(t, c, cmdConnect, dst); code != repOK {
				t.Fatalf("reply %d", code)
			}
			msg := bytes.Repeat([]byte("warp"), 100_000)
			go func() { _, _ = c.Write(msg); _ = c.CloseWrite() }()
			got, err := io.ReadAll(c)
			must(t, err)
			if !bytes.Equal(got, msg) {
				t.Fatalf("got %d bytes, want %d", len(got), len(msg))
			}
		})
	}
}

func TestErrorReplies(t *testing.T) {
	t.Parallel()
	s := start(t, Config{})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	closed := l.Addr().(*net.TCPAddr).AddrPort()
	_ = l.Close()

	if code, _ := request(t, dial(t, s), cmdConnect, appendAddr(nil, closed)); code != repRefused {
		t.Errorf("refused: reply %d", code)
	}
	if code, _ := request(t, dial(t, s), cmdConnect, domain("host.invalid", 80)); code != repHostUnreachable {
		t.Errorf("unknown host: reply %d", code)
	}
	if code, _ := request(t, dial(t, s), 0x02, appendAddr(nil, closed)); code != repCmdUnsupported {
		t.Errorf("BIND: reply %d", code)
	}
	if code, _ := request(t, dial(t, s), cmdConnect, []byte{9}); code != repAtypUnsupported {
		t.Errorf("bad address type: reply %d", code)
	}
}

func TestAuth(t *testing.T) {
	t.Parallel()
	s := start(t, Config{Username: "user", Password: "secret"})
	try := func(method byte, user, pass string) []byte {
		c, err := net.Dial("tcp", s.Addr().String())
		must(t, err)
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = c.Write([]byte{5, 1, method})
		must(t, err)
		got := read(t, c, 2)
		if got[1] != methodPassword {
			return got
		}
		b := append([]byte{1, byte(len(user))}, user...)
		b = append(append(b, byte(len(pass))), pass...)
		_, err = c.Write(b)
		must(t, err)
		return read(t, c, 2)
	}
	if got := try(methodNone, "", ""); got[1] != methodReject {
		t.Errorf("no auth offered: %x", got)
	}
	if got := try(methodPassword, "user", "wrong"); got[1] == 0 {
		t.Error("wrong password accepted")
	}
	if got := try(methodPassword, "user", "secret"); got[1] != 0 {
		t.Errorf("right password rejected: %x", got)
	}
}

// udpClient returns a socket that talks to the relay port.
func udpClient(t *testing.T, s *Server) net.Conn {
	t.Helper()
	c, err := net.Dial("udp", s.Addr().String())
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func associate(t *testing.T, s *Server) net.Conn {
	t.Helper()
	c := dial(t, s)
	code, bind := request(t, c, cmdAssociate, appendAddr(nil, netip.MustParseAddrPort("0.0.0.0:0")))
	if code != repOK || !bind.ip.IsUnspecified() || bind.port != s.Addr().Port() {
		t.Fatalf("reply %d, bind %s", code, bind)
	}
	return c
}

// roundTrip reports whether msg comes back, and from which address.
func roundTrip(t *testing.T, c net.Conn, dst []byte, msg string) (addr, bool) {
	t.Helper()
	_, err := c.Write(append(append([]byte{0, 0, 0}, dst...), msg...))
	must(t, err)
	_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	b := make([]byte, maxDatagram)
	n, err := c.Read(b)
	if err != nil {
		return addr{}, false
	}
	r := bytes.NewReader(b[3:n])
	from, err := readAddr(r)
	must(t, err)
	got, _ := io.ReadAll(r)
	if string(got) != msg {
		t.Fatalf("got %d bytes, want %d", len(got), len(msg))
	}
	return from, true
}

func TestUDP(t *testing.T) {
	t.Parallel()
	s := start(t, Config{})
	echo := echoUDP(t, "127.0.0.1:0")
	associate(t, s)
	c := udpClient(t, s)

	large := string(bytes.Repeat([]byte("x"), 9000))
	for name, tc := range map[string]struct {
		dst []byte
		msg string
	}{
		"ipv4":   {appendAddr(nil, echo), "hello"},
		"domain": {domain("echo.test", echo.Port()), "hello"},
		"large":  {appendAddr(nil, echo), large},
		"empty":  {appendAddr(nil, echo), ""},
	} {
		from, ok := roundTrip(t, c, tc.dst, tc.msg)
		if !ok || from.ip != echo.Addr() || from.port != echo.Port() {
			t.Errorf("%s: ok=%t from=%s", name, ok, from)
		}
	}

	// Malformed datagrams are ignored and do not break the session.
	for _, b := range [][]byte{{}, {0}, {0, 0, 0}, {0, 0, 1, 1, 1, 2, 3, 4, 0, 1}, {0, 0, 0, 3, 200, 'a'}, {0, 0, 0, 9, 1}} {
		_, err := c.Write(b)
		must(t, err)
	}
	if _, ok := roundTrip(t, c, appendAddr(nil, echo), "still alive"); !ok {
		t.Error("session broke after malformed datagrams")
	}
}

func TestUDPv6(t *testing.T) {
	t.Parallel()
	s := start(t, Config{})
	echo := echoUDP(t, "[::1]:0")
	associate(t, s)
	if from, ok := roundTrip(t, udpClient(t, s), appendAddr(nil, echo), "v6"); !ok || from.ip != echo.Addr() {
		t.Fatalf("ok=%t from=%s", ok, from)
	}
}

func TestUDPNeedsAssociation(t *testing.T) {
	t.Parallel()
	s := start(t, Config{})
	echo := appendAddr(nil, echoUDP(t, "127.0.0.1:0"))
	c := udpClient(t, s)
	if _, ok := roundTrip(t, c, echo, "x"); ok {
		t.Fatal("relayed without an association")
	}
	ctrl := associate(t, s)
	if _, ok := roundTrip(t, c, echo, "x"); !ok {
		t.Fatal("not relayed with an association")
	}
	_ = ctrl.Close()
	waitSessions(t, s, 0)
	if _, ok := roundTrip(t, c, echo, "x"); ok {
		t.Fatal("relayed after the association ended")
	}
}

// Clients behind Docker's proxy share one IP. Closing either association must
// not cut off the other client, whichever order they started sending in.
func TestUDPSharedClientIP(t *testing.T) {
	t.Parallel()
	s := start(t, Config{})
	echo := appendAddr(nil, echoUDP(t, "127.0.0.1:0"))
	first, second := associate(t, s), associate(t, s)
	a, b := udpClient(t, s), udpClient(t, s)
	for range 20 {
		_, okB := roundTrip(t, b, echo, "from b")
		_, okA := roundTrip(t, a, echo, "from a")
		if !okA || !okB {
			t.Fatalf("a=%t b=%t", okA, okB)
		}
	}
	_ = first.Close()
	time.Sleep(50 * time.Millisecond)
	if _, ok := roundTrip(t, b, echo, "from b"); !ok {
		t.Fatal("closing one association cut off another client")
	}
	_ = second.Close()
	waitSessions(t, s, 0)
}

func TestUDPIdleTimeout(t *testing.T) {
	t.Parallel()
	s := start(t, Config{UDPTimeout: 200 * time.Millisecond})
	echo := appendAddr(nil, echoUDP(t, "127.0.0.1:0"))
	associate(t, s)
	c := udpClient(t, s)
	for range 2 { // the second round opens a new session
		if _, ok := roundTrip(t, c, echo, "x"); !ok {
			t.Fatal("no reply")
		}
		waitSessions(t, s, 0)
	}
}

func TestAdvertise(t *testing.T) {
	t.Parallel()
	want := netip.MustParseAddrPort("203.0.113.7:21080")
	s := start(t, Config{Advertise: want})
	_, bind := request(t, dial(t, s), cmdAssociate, appendAddr(nil, netip.MustParseAddrPort("0.0.0.0:0")))
	if bind.ip != want.Addr() || bind.port != want.Port() {
		t.Fatalf("bind %s", bind)
	}
}

func waitSessions(t *testing.T, s *Server, want int) {
	t.Helper()
	var n int
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		s.relay.mu.Lock()
		n = len(s.relay.sessions)
		s.relay.mu.Unlock()
		if n == want {
			return
		}
	}
	t.Fatalf("%d sessions, want %d", n, want)
}
