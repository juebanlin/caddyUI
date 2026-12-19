package certmagic

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap"
)

// Real UDP and TCP on the same loopback port. Never use public DNS or a live CA.
func dualTestResolver(t *testing.T, udp, tcp string) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	packet, err := net.ListenPacket("udp4", addr)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	handler := func(mode string) dns.HandlerFunc {
		return func(w dns.ResponseWriter, q *dns.Msg) {
			if mode == "silent" {
				return
			}
			m := new(dns.Msg).SetReply(q)
			h := dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}
			switch mode {
			case "nxdomain":
				m.Rcode = dns.RcodeNameError
			case "servfail":
				m.Rcode = dns.RcodeServerFailure
			case "empty":
			case "alias", "loop":
				if h.Name != "alias.test." || mode == "loop" {
					h.Rrtype = dns.TypeCNAME
					m.Answer = []dns.RR{&dns.CNAME{Hdr: h, Target: "alias.test."}}
				} else {
					m.Answer = []dns.RR{&dns.TXT{Hdr: h, Txt: []string{"current"}}}
				}
			default:
				if mode == "unrelated" {
					h.Name = "unrelated.test."
				}
				if mode == "truncated" {
					m.Truncated = true
				}
				value := []string{"cur", "rent"}
				if mode == "stale" {
					value = []string{"old"}
				}
				m.Answer = []dns.RR{&dns.TXT{Hdr: h, Txt: value}}
			}
			_ = w.WriteMsg(m)
		}
	}
	for _, server := range []*dns.Server{{PacketConn: packet, Handler: handler(udp)}, {Listener: listener, Handler: handler(tcp)}} {
		ready := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		go func() {
			if err := server.ActivateAndServe(); err != nil {
				t.Error(err)
			}
		}()
		select {
		case <-ready:
		case <-time.After(3 * time.Second):
			t.Fatal("DNS server did not start")
		}
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	return addr
}

func TestCaddyUIDualTXT(t *testing.T) {
	for _, tc := range []struct {
		udp, tcp string
		want     bool
	}{
		{"stale", "match", true}, {"match", "stale", true}, {"nxdomain", "match", true},
		{"silent", "match", true}, {"match", "silent", true}, {"servfail", "alias", true},
		{"empty", "stale", false}, {"stale", "stale", false}, {"unrelated", "truncated", false},
		{"loop", "nxdomain", false}, {"servfail", "empty", false},
	} {
		t.Run(tc.udp+"-"+tc.tcp, func(t *testing.T) {
			addr := dualTestResolver(t, tc.udp, tc.tcp)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			ok, err := checkDNSPropagation(ctx, zap.NewNop(), "_acme-challenge.example.test", dns.TypeTXT, "current", false, []string{addr})
			if err != nil || ok != tc.want {
				t.Fatalf("ready=%v err=%v", ok, err)
			}
		})
	}
	bad := dualTestResolver(t, "nxdomain", "stale")
	good := dualTestResolver(t, "match", "match")
	ok, err := checkDualTXT(t.Context(), "example.test.", "current", []string{bad, good})
	if !ok || err != nil {
		t.Fatalf("second resolver: %v, %v", ok, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ok, err := checkDualTXT(ctx, "example.test.", "current", []string{good}); ok || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
}
