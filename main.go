// Command warp exposes Cloudflare WARP as a SOCKS5 proxy (TCP and UDP).
package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Kingroyal78/warp/internal/socks"
	"github.com/Kingroyal78/warp/internal/warp"
)

const devicePath = "/data/device.json"

type settings struct {
	port       uint16
	user, pass string
	advertise  netip.AddrPort
	udpTimeout time.Duration
	dns        []netip.Addr
	http2      bool
	acceptTOS  bool
}

func main() {
	log.SetFlags(log.LstdFlags)
	s, err := load(os.Getenv)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if len(os.Args) > 1 {
		if os.Args[1] != "healthcheck" {
			log.Fatalf("unknown command %q", os.Args[1])
		}
		if err := healthcheck(s); err != nil {
			log.Fatalf("unhealthy: %v", err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, s); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, s settings) error {
	dev, err := warp.LoadOrRegister(ctx, devicePath, s.acceptTOS)
	if err != nil {
		return err
	}
	tunnel, err := warp.Start(ctx, dev, s.dns, s.http2)
	if err != nil {
		return err
	}
	srv, err := socks.Listen(socks.Config{
		Listen:     ":" + strconv.Itoa(int(s.port)),
		Username:   s.user,
		Password:   s.pass,
		Advertise:  s.advertise,
		UDPTimeout: s.udpTimeout,
		Egress:     tunnel,
	})
	if err != nil {
		return err
	}
	log.Printf("SOCKS5 (tcp+udp) listening on %s, auth %t", srv.Addr(), s.user != "")
	return srv.Serve(ctx)
}

func load(getenv func(string) string) (settings, error) {
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	s := settings{user: getenv("SOCKS_USER"), pass: getenv("SOCKS_PASS")}

	port, err := strconv.ParseUint(get("SOCKS_PORT", "1080"), 10, 16)
	if err != nil || port == 0 {
		return s, fmt.Errorf("SOCKS_PORT must be 1-65535")
	}
	s.port = uint16(port)

	if (s.user == "") != (s.pass == "") {
		return s, fmt.Errorf("set both SOCKS_USER and SOCKS_PASS, or neither")
	}
	if len(s.user) > 255 || len(s.pass) > 255 {
		return s, fmt.Errorf("SOCKS_USER and SOCKS_PASS are limited to 255 bytes")
	}

	if v := get("ADVERTISE_ADDR", ""); v != "" {
		if ip, err := netip.ParseAddr(v); err == nil {
			s.advertise = netip.AddrPortFrom(ip, s.port)
		} else if s.advertise, err = netip.ParseAddrPort(v); err != nil {
			return s, fmt.Errorf("ADVERTISE_ADDR must be IP or IP:port, got %q", v)
		}
	}

	if s.udpTimeout, err = time.ParseDuration(get("UDP_TIMEOUT", "60s")); err != nil || s.udpTimeout <= 0 {
		return s, fmt.Errorf("UDP_TIMEOUT must be a positive duration such as 60s")
	}
	for _, v := range strings.Split(get("WARP_DNS", "1.1.1.1,1.0.0.1"), ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(v))
		if err != nil {
			return s, fmt.Errorf("WARP_DNS: %w", err)
		}
		s.dns = append(s.dns, ip)
	}
	if s.http2, err = strconv.ParseBool(get("WARP_HTTP2", "false")); err != nil {
		return s, fmt.Errorf("WARP_HTTP2 must be true or false")
	}
	s.acceptTOS = get("WARP_ACCEPT_TOS", "") == "yes"
	return s, nil
}

// healthcheck asks Cloudflare through the proxy whether we arrive over WARP.
func healthcheck(s settings) error {
	proxy := &url.URL{Scheme: "socks5h", Host: "127.0.0.1:" + strconv.Itoa(int(s.port))}
	if s.user != "" {
		proxy.User = url.UserPassword(s.user, s.pass)
	}
	client := &http.Client{
		Timeout:   8 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxy)},
	}
	resp, err := client.Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "warp="); ok {
			if v == "off" {
				return fmt.Errorf("traffic is not leaving through WARP")
			}
			return nil
		}
	}
	return fmt.Errorf("unexpected response: %s", resp.Status)
}
