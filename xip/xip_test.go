package xip

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startTestServer serves a new instance on an ephemeral loopback port, over UDP and TCP, and returns its address.
func startTestServer(t *testing.T, opts ...Option) string {
	t.Helper()
	xip, err := NewXip(opts...)
	if err != nil {
		t.Fatalf("NewXip: %v", err)
	}
	return serveTestXip(t, xip)
}

// listenTestTransports binds a UDP socket and a TCP listener on the same ephemeral loopback port, the way the server is reached in production.
func listenTestTransports(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	// A port free for UDP can be taken for TCP by another process, so a few ports are tried.
	for range 20 {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("binding a loopback UDP socket: %v", err)
		}
		listener, err := net.Listen("tcp", conn.LocalAddr().String())
		if err == nil {
			return conn, listener
		}
		conn.Close()
	}
	t.Fatal("found no loopback port free for both UDP and TCP in 20 attempts")
	return nil, nil
}

// serveTestXip serves xip on an ephemeral loopback port, over UDP and TCP, until the test ends, then checks that Serve returned nil.
func serveTestXip(t *testing.T, xip *Xip) string {
	t.Helper()
	conn, listener := listenTestTransports(t)
	address := conn.LocalAddr().String()

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- xip.Serve(ctx, conn, listener) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-served:
			if err != nil {
				t.Errorf("Serve returned %v after cancellation, want nil", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("Serve did not return within 10 seconds of cancellation")
		}
	})
	return address
}

func queryTestServer(t *testing.T, address string, name string, qtype uint16) *dns.Msg {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	query := new(dns.Msg)
	query.SetQuestion(name, qtype)
	query.RecursionDesired = false
	client := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	resp, _, err := client.ExchangeContext(ctx, query, address)
	if err != nil {
		t.Fatalf("querying %s for %s %s: %v", address, name, dns.TypeToString[qtype], err)
	}
	return resp
}

// TestInstanceIsolation shows that each instance answers from its own zone: its own records, and a refusal for the other instance's names.
func TestInstanceIsolation(t *testing.T) {
	instances := []struct {
		domain, other, marker string
	}{
		{domain: "one.test", other: "two.test", marker: "one"},
		{domain: "two.test", other: "one.test", marker: "two"},
	}
	servers := make([]string, len(instances))
	for i, instance := range instances {
		servers[i] = startTestServer(t, WithDomain(instance.domain), withTestZone(t, fmt.Sprintf("marker TXT %q\n", instance.marker)))
	}

	for i, instance := range instances {
		t.Run(instance.domain+" answers from its own zone file", func(t *testing.T) {
			resp := queryTestServer(t, servers[i], "marker."+instance.domain+".", dns.TypeTXT)
			want := rrStrings(t, fmt.Sprintf("marker.%s. 300 IN TXT %q", instance.domain, instance.marker))
			if resp.Rcode != dns.RcodeSuccess || !slices.Equal(stringsOf(resp.Answer), want) {
				t.Errorf("want NOERROR and %q, received:\n%s", want, resp)
			}
		})
		t.Run(instance.domain+" refuses the names of "+instance.other, func(t *testing.T) {
			resp := queryTestServer(t, servers[i], "ns1."+instance.other+".", dns.TypeA)
			if resp.Rcode != dns.RcodeRefused || len(resp.Answer) != 0 {
				t.Errorf("want REFUSED without answer, received:\n%s", resp)
			}
		})
	}
}

func newServeTestXip(t *testing.T, domain string, opts ...Option) *Xip {
	t.Helper()
	xip, err := NewXip(append([]Option{WithDomain(domain), withTestZone(t, "")}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return xip
}

func TestServeStopsOnCancel(t *testing.T) {
	xip := newServeTestXip(t, "serve-cancel.test")
	conn, listener := listenTestTransports(t)
	address := conn.LocalAddr().String()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- xip.Serve(ctx, conn, listener) }()

	for _, network := range []string{"udp", "tcp"} {
		resp := exchangeOver(t, network, address, ask("ns1.serve-cancel.test.", dns.TypeA))
		if len(resp.Answer) != 1 {
			t.Fatalf("got %d answers over %s before cancellation, want 1:\n%s", len(resp.Answer), network, resp)
		}
	}

	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve returned %v after cancellation, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return within 10 seconds of cancellation")
	}

	rebound, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatalf("binding %s over UDP again after Serve returned: %v", address, err)
	}
	if err := rebound.Close(); err != nil {
		t.Error(err)
	}
	relistened, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("listening on %s over TCP again after Serve returned: %v", address, err)
	}
	if err := relistened.Close(); err != nil {
		t.Error(err)
	}
}

func TestServeRequiresBothTransports(t *testing.T) {
	xip := newServeTestXip(t, "serve-both.test")
	conn, listener := listenTestTransports(t)
	address := conn.LocalAddr().String()
	listener.Close()
	if err := xip.Serve(t.Context(), conn, nil); err == nil {
		t.Fatal("Serve without a TCP listener returned nil, want an error")
	}
	rebound, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatalf("the UDP socket is still bound after Serve refused to start: %v", err)
	}
	rebound.Close()
}

func TestServeReportsReadLoopError(t *testing.T) {
	xip := newServeTestXip(t, "serve-error.test")
	conn, listener := listenTestTransports(t)

	served := make(chan error, 1)
	go func() { served <- xip.Serve(t.Context(), conn, listener) }()

	// An answered query proves the read loop is running, so the close below hits the loop and not the start.
	queryTestServer(t, conn.LocalAddr().String(), "ns1.serve-error.test.", dns.TypeA)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-served:
		if err == nil || !strings.Contains(err.Error(), "over UDP") {
			t.Fatalf("Serve returned %v after its socket was closed from outside, want an error naming UDP", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return within 10 seconds of its socket being closed")
	}
}

// heldListener keeps a failed Accept from returning until letGo is called: the read loop that called it cannot end before that. It also records that it was closed.
type heldListener struct {
	net.Listener
	failed   chan struct{}
	release  chan struct{}
	failOnce sync.Once
	goOnce   sync.Once
	closed   atomic.Bool
}

func newHeldListener(listener net.Listener) *heldListener {
	return &heldListener{Listener: listener, failed: make(chan struct{}), release: make(chan struct{})}
}

func (l *heldListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		l.failOnce.Do(func() { close(l.failed) })
		<-l.release
	}
	return conn, err
}

func (l *heldListener) Close() error {
	l.closed.Store(true)
	return l.Listener.Close()
}

func (l *heldListener) letGo() {
	l.goOnce.Do(func() { close(l.release) })
}

func TestServeWaitsForTheOtherReadLoopWhenAServerFailsToStart(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		t.Skip("the library sets no socket options on this system, so a closed socket does not keep its UDP server from starting")
	}
	xip := newServeTestXip(t, "serve-start.test")
	conn, listener := listenTestTransports(t)
	// The library sets the socket's options before it starts reading, which fails on a closed socket: the UDP server never starts, while the TCP one does.
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	held := newHeldListener(listener)
	// A Serve that waits for the read loop without closing the listener would otherwise stay in Accept after the test has failed.
	t.Cleanup(func() {
		listener.Close()
		held.letGo()
	})

	served := make(chan error, 1)
	go func() { served <- xip.Serve(t.Context(), conn, held) }()

	var err error
	select {
	case <-held.failed:
		// The TCP read loop is in Accept and cannot end. Longer than shutdownTimeout, so that it is Serve that waits for the loop and not only the library's bounded shutdown.
		select {
		case err := <-served:
			t.Fatalf("Serve returned %v while its TCP read loop had not ended", err)
		case <-time.After(shutdownTimeout + 500*time.Millisecond):
		}
		held.letGo()
		select {
		case err = <-served:
		case <-time.After(10 * time.Second):
			t.Fatal("Serve did not return within 10 seconds of its TCP read loop ending")
		}
	case err = <-served:
		// Serve can stop the TCP server before its read loop reaches Accept, and the loop then ends without calling it: there is nothing to hold, and this run shows less than the other branch. A loop that Serve did not stop is still there and fails in Accept once Serve has closed the listener, which it is given 100 milliseconds to do.
		select {
		case <-held.failed:
			t.Fatalf("Serve returned %v while its TCP read loop had not ended", err)
		case <-time.After(100 * time.Millisecond):
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return within 10 seconds of its UDP server failing to start")
	}
	if err == nil || strings.Count(err.Error(), "over UDP") != 1 || strings.Contains(err.Error(), "over TCP") {
		t.Fatalf("Serve returned %v after its UDP server failed to start, want one error naming UDP and none naming TCP", err)
	}

	// Listening on the address again would show the same, but the port has been free for another process to take since the shutdown.
	if !held.closed.Load() {
		t.Error("Serve returned without closing its TCP listener")
	}
}

func TestNewXipValidation(t *testing.T) {
	zone := withTestZone(t, "")
	tests := []struct {
		name    string
		opts    []Option
		wantErr string
	}{
		{name: "no domain", opts: []Option{zone}, wantErr: `xip: invalid domain "": empty`},
		{name: "no zone file", opts: []Option{WithDomain("validation.test")}, wantErr: "xip: a zone file is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			xip, err := NewXip(tt.opts...)
			if err == nil || err.Error() != tt.wantErr {
				t.Errorf("NewXip error = %v, want %q", err, tt.wantErr)
			}
			if xip != nil {
				t.Error("NewXip returned a server together with an error")
			}
		})
	}

	t.Run("domain in canonical form", func(t *testing.T) {
		xip, err := NewXip(WithDomain("Example.COM."), zone)
		if err != nil {
			t.Fatal(err)
		}
		if xip.domain != "example.com" {
			t.Errorf("domain = %q, want example.com", xip.domain)
		}
		if err := xip.AddChallenge("_acme-challenge.example.com", "token"); err != nil {
			t.Errorf("AddChallenge at the canonical challenge name: %v", err)
		}
		address := serveTestXip(t, xip)

		resp := queryTestServer(t, address, "ns1.example.com.", dns.TypeA)
		if len(resp.Answer) != 1 {
			t.Fatalf("got %d answers, want 1:\n%s", len(resp.Answer), resp)
		}
		if a, ok := resp.Answer[0].(*dns.A); !ok || a.Hdr.Name != "ns1.example.com." || a.A.String() != "192.0.2.10" {
			t.Errorf("answer = %q, want ns1.example.com. A 192.0.2.10", resp.Answer[0])
		}
		txt := queryTestServer(t, address, "_acme-challenge.example.com.", dns.TypeTXT)
		if len(txt.Answer) != 1 {
			t.Errorf("challenge TXT: got %d answers, want 1:\n%s", len(txt.Answer), txt)
		}
	})
}
