// Package target provides host profiling from observed network traffic.
// It builds host profiles tracking services, OS hints, and communication patterns.
package target

import (
	"net/netip"
	"sort"
	"sync"

	"github.com/loudmumble/lamprey/pkg/capture"
)

// TTLOSEntry maps a TTL range to an OS family guess.
type TTLOSEntry struct {
	Min    int
	Max    int
	OSName string
}

// TTLOSMap maps TTL ranges to OS families.
var TTLOSMap = []TTLOSEntry{
	{0, 32, "Unknown/Custom"},
	{33, 64, "Linux/Unix"},
	{65, 128, "Windows"},
	{129, 255, "Solaris/AIX"},
}

// GuessOS guesses the OS family from an IP TTL value.
func GuessOS(ttl int) string {
	for _, entry := range TTLOSMap {
		if ttl >= entry.Min && ttl <= entry.Max {
			return entry.OSName
		}
	}
	return "Unknown"
}

// ServiceInfo represents a detected service on a target host.
type ServiceInfo struct {
	Port        int     `json:"port"`
	Protocol    string  `json:"protocol"`
	ServiceName string  `json:"service_name,omitempty"`
	Banner      string  `json:"banner,omitempty"`
	FirstSeen   float64 `json:"first_seen,omitempty"`
	LastSeen    float64 `json:"last_seen,omitempty"`
	PacketCount int     `json:"packet_count"`
}

// Update updates timestamps and packet count.
func (s *ServiceInfo) Update(timestamp float64) {
	if s.FirstSeen == 0 || timestamp < s.FirstSeen {
		s.FirstSeen = timestamp
	}
	if timestamp > s.LastSeen {
		s.LastSeen = timestamp
	}
	s.PacketCount++
}

// HostProfile is a profile of a discovered network host.
type HostProfile struct {
	IP           string               `json:"ip"`
	Services     map[int]*ServiceInfo `json:"services"`
	OSHints      []string             `json:"os_hints"`
	TTLValues    []int                `json:"ttl_values"`
	MACAddress   string               `json:"mac_address,omitempty"`
	FirstSeen    float64              `json:"first_seen,omitempty"`
	LastSeen     float64              `json:"last_seen,omitempty"`
	TotalPackets int                  `json:"total_packets"`
	Peers        map[string]bool      `json:"-"`
}

// NewHostProfile creates a new host profile.
func NewHostProfile(ip string) *HostProfile {
	return &HostProfile{
		IP:       ip,
		Services: make(map[int]*ServiceInfo),
		Peers:    make(map[string]bool),
	}
}

// AddService registers a service on this host.
func (h *HostProfile) AddService(port int, protocol string, serviceName string, timestamp float64) *ServiceInfo {
	if svc, ok := h.Services[port]; ok {
		if timestamp > 0 {
			svc.Update(timestamp)
		}
		if serviceName != "" && svc.ServiceName == "" {
			svc.ServiceName = serviceName
		}
		return svc
	}
	svc := &ServiceInfo{
		Port:        port,
		Protocol:    protocol,
		ServiceName: serviceName,
		FirstSeen:   timestamp,
		LastSeen:    timestamp,
		PacketCount: 1,
	}
	h.Services[port] = svc
	return svc
}

// UpdateTiming updates host first/last seen timestamps.
func (h *HostProfile) UpdateTiming(timestamp float64) {
	if h.FirstSeen == 0 || timestamp < h.FirstSeen {
		h.FirstSeen = timestamp
	}
	if timestamp > h.LastSeen {
		h.LastSeen = timestamp
	}
	h.TotalPackets++
}

const (
	maxTTLHistory   = 32
	DefaultMaxHosts = 50_000
)

// AddTTL records a TTL observation (bounded to avoid unbounded growth) and updates OS hints.
func (h *HostProfile) AddTTL(ttl int) {
	if len(h.TTLValues) < maxTTLHistory {
		h.TTLValues = append(h.TTLValues, ttl)
	}
	osGuess := GuessOS(ttl)
	for _, hint := range h.OSHints {
		if hint == osGuess {
			return
		}
	}
	h.OSHints = append(h.OSHints, osGuess)
}

func (h *HostProfile) clone() *HostProfile {
	if h == nil {
		return nil
	}
	cp := &HostProfile{
		IP:           h.IP,
		Services:     make(map[int]*ServiceInfo, len(h.Services)),
		OSHints:      append([]string(nil), h.OSHints...),
		TTLValues:    append([]int(nil), h.TTLValues...),
		MACAddress:   h.MACAddress,
		FirstSeen:    h.FirstSeen,
		LastSeen:     h.LastSeen,
		TotalPackets: h.TotalPackets,
		Peers:        make(map[string]bool, len(h.Peers)),
	}
	for p, s := range h.Services {
		sc := *s
		cp.Services[p] = &sc
	}
	for peer, v := range h.Peers {
		cp.Peers[peer] = v
	}
	return cp
}

// Summary returns a structured summary of this host.
func (h *HostProfile) Summary() map[string]interface{} {
	services := make([]map[string]interface{}, 0)
	ports := make([]int, 0, len(h.Services))
	for p := range h.Services {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	for _, p := range ports {
		s := h.Services[p]
		services = append(services, map[string]interface{}{
			"port":     s.Port,
			"protocol": s.Protocol,
			"service":  s.ServiceName,
			"packets":  s.PacketCount,
		})
	}

	peers := make([]string, 0, len(h.Peers))
	for p := range h.Peers {
		peers = append(peers, p)
	}
	sort.Strings(peers)

	return map[string]interface{}{
		"ip":            h.IP,
		"mac":           h.MACAddress,
		"os_hints":      h.OSHints,
		"services":      services,
		"peers":         peers,
		"total_packets": h.TotalPackets,
		"first_seen":    h.FirstSeen,
		"last_seen":     h.LastSeen,
	}
}

// TargetIdentifier builds host profiles from observed network traffic.
type TargetIdentifier struct {
	Hosts    map[string]*HostProfile
	MaxHosts int
	order    []string
	mu       sync.Mutex
}

// NewTargetIdentifier creates a new target identifier.
func NewTargetIdentifier() *TargetIdentifier {
	return &TargetIdentifier{
		Hosts:    make(map[string]*HostProfile),
		MaxHosts: DefaultMaxHosts,
	}
}

// ephemeralPortMin is the start of the dynamic/ephemeral port range used by
// Linux (32768+) and Windows/IANA (49152+) client sockets.
const ephemeralPortMin = 32768

func isEphemeralPort(p int) bool { return p >= ephemeralPortMin }

// serviceSides decides which endpoint of a packet (if any) is evidently a
// listening service, so client source ports and unanswered probes are not
// reported as open ports:
//   - TCP packets without ACK (SYN, NULL, FIN probes) and RSTs prove nothing;
//   - TCP SYN-ACK proves the sender is listening on its source port;
//   - other TCP/UDP traffic attributes the service to the side using a
//     non-ephemeral port while the peer uses an ephemeral one (TCP only, the
//     lower port when both are non-ephemeral). For UDP only the sender is
//     credited, since a datagram to a port does not prove anything listens.
func serviceSides(p *capture.ParsedPacket) (srcSvc, dstSvc bool) {
	switch {
	case p.TCP != nil:
		t := p.TCP
		if t.Flags&capture.TCPRst != 0 || t.IsSyn() {
			return false, false
		}
		if t.IsSynAck() {
			return true, false
		}
		// The port-based fallback needs established traffic: NULL, FIN-only and
		// other probes without ACK prove nothing about the peer listening.
		if t.Flags&capture.TCPAck == 0 {
			return false, false
		}
		sp, dp := t.SrcPort, t.DstPort
		switch {
		case !isEphemeralPort(sp) && isEphemeralPort(dp):
			return true, false
		case isEphemeralPort(sp) && !isEphemeralPort(dp):
			return false, true
		case !isEphemeralPort(sp) && !isEphemeralPort(dp):
			if sp < dp {
				return true, false
			}
			if dp < sp {
				return false, true
			}
		}
		return false, false
	case p.UDP != nil:
		sp, dp := p.UDP.SrcPort, p.UDP.DstPort
		if (!isEphemeralPort(sp) && isEphemeralPort(dp)) || (sp == dp && !isEphemeralPort(sp)) {
			return true, false
		}
	}
	return false, false
}

// Process processes a single packet to update host profiles.
func (t *TargetIdentifier) Process(packet *capture.ParsedPacket) []*HostProfile {
	t.mu.Lock()
	defer t.mu.Unlock()

	var updated []*HostProfile
	if packet.IP == nil {
		return updated
	}

	// Process source host
	src := t.getOrCreate(packet.IP.SrcIP)
	src.UpdateTiming(packet.Timestamp)
	src.AddTTL(packet.IP.TTL)
	src.Peers[packet.IP.DstIP] = true
	if packet.Ethernet != nil {
		src.MACAddress = packet.Ethernet.SrcMAC
	}
	srcSvc, dstSvc := serviceSides(packet)
	if srcSvc {
		if packet.TCP != nil {
			src.AddService(packet.TCP.SrcPort, "tcp", "", packet.Timestamp)
		} else if packet.UDP != nil {
			src.AddService(packet.UDP.SrcPort, "udp", "", packet.Timestamp)
		}
	}
	updated = append(updated, src)

	// Process destination host
	dst := t.getOrCreate(packet.IP.DstIP)
	dst.UpdateTiming(packet.Timestamp)
	dst.Peers[packet.IP.SrcIP] = true
	if packet.Ethernet != nil {
		dst.MACAddress = packet.Ethernet.DstMAC
	}
	if dstSvc {
		if packet.TCP != nil {
			dst.AddService(packet.TCP.DstPort, "tcp", "", packet.Timestamp)
		} else if packet.UDP != nil {
			dst.AddService(packet.UDP.DstPort, "udp", "", packet.Timestamp)
		}
	}
	updated = append(updated, dst)

	return updated
}

// ProcessMany processes multiple packets.
func (t *TargetIdentifier) ProcessMany(packets []*capture.ParsedPacket) map[string]*HostProfile {
	for _, pkt := range packets {
		t.Process(pkt)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	result := make(map[string]*HostProfile, len(t.Hosts))
	for k, v := range t.Hosts {
		result[k] = v.clone()
	}
	return result
}

// GetHost gets a snapshot of a host profile by IP.
func (t *TargetIdentifier) GetHost(ip string) *HostProfile {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Hosts[ip].clone()
}

// GetAllHosts returns snapshots of all discovered host profiles.
func (t *TargetIdentifier) GetAllHosts() []*HostProfile {
	t.mu.Lock()
	defer t.mu.Unlock()
	hosts := make([]*HostProfile, 0, len(t.Hosts))
	for _, h := range t.Hosts {
		hosts = append(hosts, h.clone())
	}
	// Deterministic order (by numeric address) so output is reproducible.
	sort.Slice(hosts, func(i, j int) bool { return lessIP(hosts[i].IP, hosts[j].IP) })
	return hosts
}

// lessIP orders addresses numerically (IPv4 before IPv6), falling back to
// string order for unparsable values.
func lessIP(a, b string) bool {
	pa, ea := netip.ParseAddr(a)
	pb, eb := netip.ParseAddr(b)
	if ea != nil || eb != nil {
		return a < b
	}
	return pa.Unmap().Less(pb.Unmap())
}

// GetServicesByPort finds all hosts running a service on a given port.
func (t *TargetIdentifier) GetServicesByPort(port int) []struct {
	IP      string
	Service *ServiceInfo
} {
	t.mu.Lock()
	defer t.mu.Unlock()
	var results []struct {
		IP      string
		Service *ServiceInfo
	}
	for ip, host := range t.Hosts {
		if svc, ok := host.Services[port]; ok {
			sc := *svc
			results = append(results, struct {
				IP      string
				Service *ServiceInfo
			}{IP: ip, Service: &sc})
		}
	}
	return results
}

// Reset clears all discovered hosts.
func (t *TargetIdentifier) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Hosts = make(map[string]*HostProfile)
	t.order = nil
}

func (t *TargetIdentifier) getOrCreate(ip string) *HostProfile {
	if h, ok := t.Hosts[ip]; ok {
		return h
	}
	maxH := t.MaxHosts
	if maxH <= 0 {
		maxH = DefaultMaxHosts
	}
	if len(t.Hosts) >= maxH && len(t.order) > 0 {
		oldest := t.order[0]
		t.order = t.order[1:]
		delete(t.Hosts, oldest)
	}
	h := NewHostProfile(ip)
	t.Hosts[ip] = h
	t.order = append(t.order, ip)
	return h
}
