// Package target provides host profiling from observed network traffic.
// It builds host profiles tracking services, OS hints, and communication patterns.
package target

import (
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

// AddTTL records a TTL observation and updates OS hints.
func (h *HostProfile) AddTTL(ttl int) {
	h.TTLValues = append(h.TTLValues, ttl)
	osGuess := GuessOS(ttl)
	for _, hint := range h.OSHints {
		if hint == osGuess {
			return
		}
	}
	h.OSHints = append(h.OSHints, osGuess)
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
	Hosts map[string]*HostProfile
	mu    sync.Mutex
}

// NewTargetIdentifier creates a new target identifier.
func NewTargetIdentifier() *TargetIdentifier {
	return &TargetIdentifier{
		Hosts: make(map[string]*HostProfile),
	}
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
	if packet.TCP != nil {
		src.AddService(packet.TCP.SrcPort, "tcp", "", packet.Timestamp)
	}
	if packet.UDP != nil {
		src.AddService(packet.UDP.SrcPort, "udp", "", packet.Timestamp)
	}
	updated = append(updated, src)

	// Process destination host
	dst := t.getOrCreate(packet.IP.DstIP)
	dst.UpdateTiming(packet.Timestamp)
	dst.Peers[packet.IP.SrcIP] = true
	if packet.Ethernet != nil {
		dst.MACAddress = packet.Ethernet.DstMAC
	}
	if packet.TCP != nil {
		dst.AddService(packet.TCP.DstPort, "tcp", "", packet.Timestamp)
	}
	if packet.UDP != nil {
		dst.AddService(packet.UDP.DstPort, "udp", "", packet.Timestamp)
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
	result := make(map[string]*HostProfile)
	for k, v := range t.Hosts {
		result[k] = v
	}
	return result
}

// GetHost gets a host profile by IP.
func (t *TargetIdentifier) GetHost(ip string) *HostProfile {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Hosts[ip]
}

// GetAllHosts returns all discovered host profiles.
func (t *TargetIdentifier) GetAllHosts() []*HostProfile {
	t.mu.Lock()
	defer t.mu.Unlock()
	hosts := make([]*HostProfile, 0, len(t.Hosts))
	for _, h := range t.Hosts {
		hosts = append(hosts, h)
	}
	return hosts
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
			results = append(results, struct {
				IP      string
				Service *ServiceInfo
			}{IP: ip, Service: svc})
		}
	}
	return results
}

// Reset clears all discovered hosts.
func (t *TargetIdentifier) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Hosts = make(map[string]*HostProfile)
}

func (t *TargetIdentifier) getOrCreate(ip string) *HostProfile {
	if h, ok := t.Hosts[ip]; ok {
		return h
	}
	h := NewHostProfile(ip)
	t.Hosts[ip] = h
	return h
}
