// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"net"
	"strings"
	"testing"
)

// The plaintext NT-hash listener is judged on the address that was bound, not
// on the name configured: a name that resolves off the machine must not pass.
func TestPlaintextNTHashListenerChecksTheBoundAddress(t *testing.T) {
	cases := []struct {
		name string
		ip   net.IP
		zone string
		ok   bool
	}{
		{"loopback v4", net.ParseIP("127.0.0.1"), "", true},
		{"loopback v6", net.ParseIP("::1"), "", true},
		{"v4-mapped loopback", net.ParseIP("::ffff:127.0.0.1"), "", true},
		{"public v4", net.ParseIP("192.0.2.1"), "", false},
		{"unspecified", net.IPv4zero, "", false},
		{"loopback with a zone", net.ParseIP("::1"), "lo0", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			real := listenTCP
			t.Cleanup(func() { listenTCP = real })
			var forced *forcedListener
			listenTCP = func(network, _ string) (net.Listener, error) {
				ln, err := real(network, "127.0.0.1:0")
				if err != nil {
					return nil, err
				}
				forced = &forcedListener{Listener: ln, addr: &net.TCPAddr{IP: tc.ip, Port: 3893, Zone: tc.zone}}
				return forced, nil
			}
			dir := t.TempDir()
			body := peopleConfig(t, dir, "\npublish_nt_hash = true\n"+sambaConfig)
			body = strings.Replace(body, `listen  = "127.0.0.1:0"`, `listen = "localhost:0"`, 1)
			cfg, err := loadConfig([]string{write(t, dir, "c.hcl", body)})
			if err != nil {
				t.Fatal(err)
			}
			srv, err := open(cfg, &safeBuffer{})
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			err = srv.listen()
			if tc.ok {
				if err != nil {
					t.Fatalf("a loopback address was refused: %v", err)
				}
				srv.stopListeners()
				return
			}
			if err == nil || !strings.Contains(err.Error(), "loopback") {
				t.Fatalf("a non-loopback bound address gave %v", err)
			}
			if !forced.closed {
				t.Error("the listener was left open")
			}
		})
	}
}

type forcedListener struct {
	net.Listener
	addr   net.Addr
	closed bool
}

func (f *forcedListener) Addr() net.Addr { return f.addr }
func (f *forcedListener) Close() error   { f.closed = true; return f.Listener.Close() }
