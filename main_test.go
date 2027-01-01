package main

import (
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}

	s, err := load(env())
	if err != nil {
		t.Fatal(err)
	}
	if s.port != 1080 || s.udpTimeout != time.Minute || len(s.dns) != 2 || s.acceptTOS || s.http2 || s.advertise.IsValid() {
		t.Errorf("unexpected defaults: %+v", s)
	}

	for in, want := range map[string]string{
		"192.0.2.1":       "192.0.2.1:2080",
		"192.0.2.1:3080":  "192.0.2.1:3080",
		"[2001:db8::1]:1": "[2001:db8::1]:1",
	} {
		s, err := load(env("SOCKS_PORT", "2080", "ADVERTISE_ADDR", in))
		if err != nil || s.advertise.String() != want {
			t.Errorf("ADVERTISE_ADDR=%s: got %s, %v", in, s.advertise, err)
		}
	}

	for _, kv := range [][]string{
		{"SOCKS_PORT", "0"}, {"SOCKS_PORT", "70000"}, {"SOCKS_USER", "only"}, {"SOCKS_PASS", "only"},
		{"ADVERTISE_ADDR", "example.com"}, {"UDP_TIMEOUT", "60"}, {"UDP_TIMEOUT", "-1s"},
		{"WARP_DNS", "dns.example"}, {"WARP_HTTP2", "maybe"},
	} {
		if _, err := load(env(kv...)); err == nil {
			t.Errorf("%v accepted", kv)
		}
	}
}
