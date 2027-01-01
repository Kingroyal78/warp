// Package warp registers a free WARP device and exposes its MASQUE tunnel as a
// userspace network stack, so no TUN device or extra privileges are needed.
package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/config"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	sni  = "consumer-masque.cloudflareclient.com"
	port = 443
	mtu  = 1280

	keepalive      = 30 * time.Second
	reconnectDelay = 2 * time.Second
)

var ErrTerms = errors.New("no WARP device registered yet: read https://www.cloudflare.com/application/terms/ and set WARP_ACCEPT_TOS=yes to register one")

// LoadOrRegister returns the device stored at path, registering a new one if
// the file does not exist. Failed registrations are retried until ctx is done.
func LoadOrRegister(ctx context.Context, path string, acceptTerms bool) (*config.Config, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		var dev config.Config
		if err := json.Unmarshal(b, &dev); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return &dev, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if !acceptTerms {
		return nil, ErrTerms
	}

	// Make sure the result can be stored first, otherwise every restart would
	// leave another orphaned device behind.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".device-*") // mode 0600
	if err != nil {
		return nil, fmt.Errorf("data directory is not writable: %w", err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	dev, err := register(ctx)
	if err != nil {
		return nil, err
	}
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := errors.Join(enc.Encode(dev), tmp.Sync(), os.Rename(tmp.Name(), path)); err != nil {
		return nil, fmt.Errorf("save device: %w", err)
	}
	log.Printf("warp: registered a new device, saved to %s", path)
	return dev, nil
}

func register(ctx context.Context) (*config.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	priv, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}

	dev := &config.Config{
		PrivateKey:   base64.StdEncoding.EncodeToString(priv),
		EndpointH2V4: config.DefaultEndpointH2V4,
		EndpointH2V6: config.DefaultEndpointH2V6,
	}
	attempt := func() error {
		if dev.ID == "" { // keep the device if only enrolling the key failed
			acc, err := api.Register("PC", "en_US", "", true)
			if err != nil {
				return fmt.Errorf("register: %w", err)
			}
			dev.ID, dev.AccessToken = acc.ID, acc.Token
		}
		acc, err := api.EnrollKey(dev.ID, dev.AccessToken, pub, "")
		if err != nil {
			return fmt.Errorf("enroll key: %w", err)
		}
		if len(acc.Config.Peers) == 0 {
			return errors.New("enroll key: response has no peers")
		}
		peer := acc.Config.Peers[0]
		v4, err := netip.ParseAddrPort(peer.Endpoint.V4)
		if err != nil {
			return fmt.Errorf("endpoint: %w", err)
		}
		v6, err := netip.ParseAddrPort(peer.Endpoint.V6)
		if err != nil {
			return fmt.Errorf("endpoint: %w", err)
		}
		dev.EndpointV4, dev.EndpointV6 = v4.Addr().String(), v6.Addr().String()
		dev.EndpointPubKey = peer.PublicKey
		dev.IPv4, dev.IPv6 = acc.Config.Interface.Addresses.V4, acc.Config.Interface.Addresses.V6
		return nil
	}

	for delay := 10 * time.Second; ; delay = min(delay*2, 10*time.Minute) {
		err := attempt()
		if err == nil {
			return dev, nil
		}
		log.Printf("warp: %v (retrying in %s)", err, delay)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}

// Tunnel implements socks.Egress on top of the WARP tunnel.
type Tunnel struct {
	net    *netstack.Net
	v4, v6 netip.Addr // our addresses inside the tunnel
}

// Start brings the tunnel up in the background and keeps it connected until
// ctx is done. http2 uses TCP instead of QUIC to reach Cloudflare.
func Start(ctx context.Context, dev *config.Config, dns []netip.Addr, http2 bool) (*Tunnel, error) {
	tlsConfig, err := tlsConfig(dev)
	if err != nil {
		return nil, err
	}
	var endpoint net.Addr
	if http2 {
		ip, err := netip.ParseAddr(dev.EndpointH2V4)
		if err != nil {
			return nil, fmt.Errorf("endpoint: %w", err)
		}
		endpoint = net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, port))
	} else {
		ip, err := netip.ParseAddr(dev.EndpointV4)
		if err != nil {
			return nil, fmt.Errorf("endpoint: %w", err)
		}
		endpoint = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port))
	}

	v4, err := netip.ParseAddr(dev.IPv4)
	if err != nil {
		return nil, fmt.Errorf("tunnel address: %w", err)
	}
	v6, err := netip.ParseAddr(dev.IPv6)
	if err != nil {
		return nil, fmt.Errorf("tunnel address: %w", err)
	}
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{v4, v6}, dns, mtu)
	if err != nil {
		return nil, err
	}

	go api.MaintainTunnel(ctx, api.MaintainTunnelConfig{
		TLSConfig:       tlsConfig,
		KeepalivePeriod: keepalive,
		Endpoint:        endpoint,
		Device:          api.NewNetstackAdapter(tun),
		MTU:             mtu,
		ReconnectDelay:  reconnectDelay,
		AlwaysReconnect: true,
		UseHTTP2:        http2,
	})
	return &Tunnel{net: tnet, v4: v4, v6: v6}, nil
}

func tlsConfig(dev *config.Config) (*tls.Config, error) {
	key, err := dev.GetEcPrivateKey()
	if err != nil {
		return nil, err
	}
	peer, err := dev.GetEcEndpointPublicKey()
	if err != nil {
		return nil, err
	}
	c, err := api.PrepareTlsConfig(key, peer, nil, sni, false)
	if err != nil {
		return nil, err
	}
	// The client certificate is self-signed and short-lived. Issue one per
	// connection so reconnects keep working however long the process runs.
	c.Certificates = nil
	c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		now := time.Now()
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(0),
			NotBefore:    now,
			NotAfter:     now.Add(24 * time.Hour),
		}, &x509.Certificate{}, &key.PublicKey, key)
		if err != nil {
			return nil, err
		}
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	}
	return c, nil
}

func (t *Tunnel) DialTCP(ctx context.Context, hostport string) (net.Conn, error) {
	return t.net.DialContext(ctx, "tcp", hostport)
}

func (t *Tunnel) ListenUDP(v6 bool) (net.PacketConn, error) {
	// The userspace stack cannot send from the unspecified address.
	ip := t.v4
	if v6 {
		ip = t.v6
	}
	return t.net.ListenUDPAddrPort(netip.AddrPortFrom(ip, 0))
}

// Resolve looks host up through the tunnel, preferring IPv4.
func (t *Tunnel) Resolve(ctx context.Context, host string) (netip.Addr, error) {
	addrs, err := t.net.LookupContextHost(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	var v6 netip.Addr
	for _, s := range addrs {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		if ip.Is4() {
			return ip, nil
		}
		v6 = ip
	}
	if !v6.IsValid() {
		return v6, &net.DNSError{Err: "no address", Name: host, IsNotFound: true}
	}
	return v6, nil
}
