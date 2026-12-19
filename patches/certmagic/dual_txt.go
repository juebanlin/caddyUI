// Caddy UI extension for CertMagic v0.25.6. Only used for DNS-01 TXT
// propagation with explicit recursive resolvers. The CA still validates DNS.
package certmagic

import (
	"context"
	"strings"

	"github.com/miekg/dns"
)

// One resolver's cached negative answer must not suppress another path.
// Bound the whole round, including CNAME lookups, to one DNS timeout.
func checkDualTXT(ctx context.Context, fqdn, expected string, resolvers []string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	round, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	// Each worker sends exactly once, even if the caller has already returned.
	results := make(chan bool, 2*len(resolvers))
	for _, ns := range resolvers {
		for _, network := range []string{"udp", "tcp"} {
			go func() {
				client := &dns.Client{Net: network, Timeout: dnsTimeout}
				results <- matchChallengeTXT(round, client, ns, dns.Fqdn(fqdn), expected)
			}()
		}
	}
	for range cap(results) {
		select {
		case ok := <-results:
			if ok && ctx.Err() == nil {
				return true, nil
			}
		case <-round.Done():
			return false, ctx.Err()
		}
	}
	// No match yet. Let CertMagic's propagation loop retry until its deadline.
	return false, ctx.Err()
}

func matchChallengeTXT(ctx context.Context, client *dns.Client, ns, name, expected string) bool {
	seen := make(map[string]bool)
	for len(seen) < 8 && ctx.Err() == nil {
		key := strings.ToLower(name)
		if seen[key] {
			return false
		}
		seen[key] = true
		msg, _, err := client.ExchangeContext(ctx, createDNSMsg(name, dns.TypeTXT, true), ns)
		if err != nil || msg == nil || msg.Truncated || msg.Rcode != dns.RcodeSuccess {
			return false
		}
		var target string
		for _, rr := range msg.Answer {
			if rr.Header().Class != dns.ClassINET || !strings.EqualFold(rr.Header().Name, name) {
				continue
			}
			switch v := rr.(type) {
			case *dns.TXT:
				if strings.Join(v.Txt, "") == expected {
					return true
				}
			case *dns.CNAME:
				target = v.Target
			}
		}
		if target == "" {
			return false
		}
		name = target
	}
	return false
}
