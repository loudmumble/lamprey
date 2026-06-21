// Package probe performs active network reconnaissance: TCP connect port
// scanning, banner grabbing, and host discovery over a CIDR. It uses the
// standard library net dialer (TCP connect scan) — no raw sockets, no CGO, fully
// cross-platform.
package probe

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PortResult is the outcome of probing one port.
type PortResult struct {
	Port    int           `json:"port"`
	Open    bool          `json:"open"`
	Service string        `json:"service,omitempty"`
	Banner  string        `json:"banner,omitempty"`
	RTT     time.Duration `json:"-"`
}

// Config tunes a scan.
type Config struct {
	Timeout     time.Duration
	Concurrency int
	GrabBanner  bool
}

func (c Config) norm() Config {
	if c.Timeout <= 0 {
		c.Timeout = 2 * time.Second
	}
	if c.Concurrency <= 0 {
		c.Concurrency = 100
	}
	return c
}

var serviceNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
	110: "pop3", 143: "imap", 443: "https", 445: "smb", 587: "smtp",
	993: "imaps", 995: "pop3s", 3306: "mysql", 3389: "rdp", 5432: "postgres",
	6379: "redis", 8080: "http-alt", 8443: "https-alt",
}

// ServiceName returns a well-known service name for a port, or "".
func ServiceName(port int) string { return serviceNames[port] }

// ScanPorts TCP-connect-scans the given ports on host, concurrently.
func ScanPorts(ctx context.Context, host string, ports []int, cfg Config) []PortResult {
	cfg = cfg.norm()
	results := make([]PortResult, len(ports))
	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup

	for i, port := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx, p int) {
			defer wg.Done()
			defer func() { <-sem }()
			results[idx] = probePort(ctx, host, p, cfg)
		}(i, port)
	}
	wg.Wait()
	return results
}

// OpenPorts is ScanPorts filtered to open ports.
func OpenPorts(ctx context.Context, host string, ports []int, cfg Config) []PortResult {
	var open []PortResult
	for _, r := range ScanPorts(ctx, host, ports, cfg) {
		if r.Open {
			open = append(open, r)
		}
	}
	return open
}

func probePort(ctx context.Context, host string, port int, cfg Config) PortResult {
	res := PortResult{Port: port, Service: ServiceName(port)}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	d := net.Dialer{Timeout: cfg.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return res
	}
	res.Open = true
	res.RTT = time.Since(start)
	if cfg.GrabBanner {
		res.Banner = grabBanner(conn, port, cfg.Timeout)
	}
	conn.Close()
	return res
}

func grabBanner(conn net.Conn, port int, timeout time.Duration) string {
	conn.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(conn)

	// Nudge request/response protocols that stay silent until spoken to.
	switch port {
	case 80, 8080, 8000:
		fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", conn.RemoteAddr())
	}
	line, _ := br.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if len(line) > 200 {
		line = line[:200]
	}
	return strings.TrimSpace(line)
}

// DiscoverHosts probes the given ports across every host in a CIDR and returns
// the addresses with at least one open port.
func DiscoverHosts(ctx context.Context, cidr string, ports []int, cfg Config) ([]string, error) {
	cfg = cfg.norm()
	hosts, err := expandCIDR(cidr)
	if err != nil {
		return nil, err
	}
	var (
		mu    sync.Mutex
		alive []string
		wg    sync.WaitGroup
	)
	sem := make(chan struct{}, cfg.Concurrency)
	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			// Per-host probe uses a smaller fan-out to bound total goroutines.
			hc := cfg
			hc.Concurrency = len(ports)
			if hc.Concurrency > 32 {
				hc.Concurrency = 32
			}
			if len(OpenPorts(ctx, host, ports, hc)) > 0 {
				mu.Lock()
				alive = append(alive, host)
				mu.Unlock()
			}
		}(h)
	}
	wg.Wait()
	sort.Strings(alive)
	return alive, nil
}

// ParsePorts parses a spec like "22,80,443,8000-8100" into a sorted unique list.
func ParsePorts(spec string) ([]int, error) {
	seen := map[int]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.Index(part, "-"); i >= 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(part[:i]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(part[i+1:]))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			for p := lo; p <= hi; p++ {
				seen[p] = true
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		seen[p] = true
	}
	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

func expandCIDR(cidr string) ([]string, error) {
	// A bare IP means a single host.
	if !strings.Contains(cidr, "/") {
		if net.ParseIP(cidr) == nil {
			return nil, fmt.Errorf("invalid host %q", cidr)
		}
		return []string{cidr}, nil
	}
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	var hosts []string
	for cur := ip.Mask(ipnet.Mask); ipnet.Contains(cur); inc(cur) {
		hosts = append(hosts, cur.String())
		if len(hosts) > 65536 {
			break // safety cap
		}
	}
	// Drop network/broadcast for IPv4 /xx with >2 hosts.
	if len(hosts) > 2 && ip.To4() != nil {
		hosts = hosts[1 : len(hosts)-1]
	}
	return hosts, nil
}

func inc(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}
