package warp

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// forward moves packets between two stacks, standing in for the WARP tunnel.
func forward(dst, src tun.Device) {
	buf, size := [][]byte{make([]byte, 65535)}, []int{0}
	for {
		if _, err := src.Read(buf, size, 0); err != nil {
			return
		}
		if _, err := dst.Write([][]byte{buf[0][:size[0]]}, 0); err != nil {
			return
		}
	}
}

// UDP must work through the userspace stack, which, unlike the kernel, cannot
// route from a socket bound to the unspecified address.
func TestTunnelUDP(t *testing.T) {
	v4, v6 := netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("2001:db8::2")
	peer4, peer6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8:1::1")
	tunA, netA, err := netstack.CreateNetTUN([]netip.Addr{v4, v6}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	tunB, netB, err := netstack.CreateNetTUN([]netip.Addr{peer4, peer6}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	go forward(tunA, tunB)
	go forward(tunB, tunA)
	tunnel := &Tunnel{net: netA, v4: v4, v6: v6}

	for _, tc := range []struct {
		name string
		peer netip.Addr
		want netip.Addr
	}{{"ipv4", peer4, v4}, {"ipv6", peer6, v6}} {
		t.Run(tc.name, func(t *testing.T) {
			dst := netip.AddrPortFrom(tc.peer, 53)
			srv, err := netB.ListenUDPAddrPort(dst)
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			go func() {
				b := make([]byte, 65535)
				for {
					n, from, err := srv.ReadFrom(b)
					if err != nil {
						return
					}
					if got := from.(*net.UDPAddr).AddrPort().Addr().Unmap(); got != tc.want {
						t.Errorf("source %s, want %s", got, tc.want)
					}
					_, _ = srv.WriteTo(b[:n], from)
				}
			}()

			c, err := tunnel.ListenUDP(tc.peer.Is6())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			for _, size := range []int{10, 1200, 4000} { // 4000 needs fragmentation
				msg := bytes.Repeat([]byte{'x'}, size)
				if _, err := c.WriteTo(msg, net.UDPAddrFromAddrPort(dst)); err != nil {
					t.Fatalf("%d bytes: %v", size, err)
				}
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				b := make([]byte, 65535)
				n, _, err := c.ReadFrom(b)
				if err != nil || !bytes.Equal(b[:n], msg) {
					t.Fatalf("%d bytes: got %d, %v", size, n, err)
				}
			}
		})
	}
}
