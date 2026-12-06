package dns

import (
	"fmt"
	"net"
	"strings"
)

// FindingDoH classifies a DNS-over-HTTPS resolver detection.
const FindingDoH FindingType = "dns_over_https"

// Known public DNS-over-HTTPS resolver hostnames (SNIs).
var dohHosts = map[string]string{
	"dns.google":                 "Google Public DNS",
	"dns.google.com":             "Google Public DNS",
	"cloudflare-dns.com":         "Cloudflare DoH",
	"mozilla.cloudflare-dns.com": "Cloudflare Mozilla DoH",
	"one.one.one.one":            "Cloudflare DoH",
	"dns.quad9.net":              "Quad9 DoH",
	"dns9.quad9.net":             "Quad9 DoH",
	"doh.opendns.com":            "OpenDNS DoH",
	"dns.nextdns.io":             "NextDNS DoH",
	"dns.adguard-dns.com":        "AdGuard DoH",
	"dns.adguard.com":            "AdGuard DoH",
	"doh.cleanbrowsing.org":      "CleanBrowsing DoH",
	"dns.mullvad.net":            "Mullvad DoH",
}

// Known public DoH resolver IP addresses (when accessed on port 443).
var dohIPs = map[string]string{
	"1.1.1.1":         "Cloudflare DoH",
	"1.0.0.1":         "Cloudflare DoH",
	"8.8.8.8":         "Google Public DNS",
	"8.8.4.4":         "Google Public DNS",
	"9.9.9.9":         "Quad9 DoH",
	"149.112.112.112": "Quad9 DoH",
	"2606:4700:4700::1111": "Cloudflare DoH",
	"2001:4860:4860::8888": "Google Public DNS",
	"2620:fe::fe":          "Quad9 DoH",
}

// CheckDoH reports whether a TLS/HTTPS connection to (dstIP, dstPort, sni)
// targets a known public DNS-over-HTTPS resolver.
func CheckDoH(dstIP string, dstPort int, sni string) (*Finding, bool) {
	if sni != "" {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sni), "."))
		if provider, ok := dohHosts[host]; ok {
			return &Finding{
				Type:   FindingDoH,
				Domain: host,
				Reason: fmt.Sprintf("TLS connection to known DoH resolver %s (%s)", host, provider),
			}, true
		}
	}
	if dstPort == 443 && dstIP != "" {
		key := dstIP
		if ip := net.ParseIP(dstIP); ip != nil {
			key = ip.String()
		}
		if provider, ok := dohIPs[key]; ok {
			return &Finding{
				Type:   FindingDoH,
				Domain: key,
				Reason: fmt.Sprintf("HTTPS/443 connection to known DoH resolver IP %s (%s)", key, provider),
			}, true
		}
	}
	return nil, false
}
