package store

import "sort"

// SessionDiff captures baseline-vs-current changes between two saved analysis sessions.
type SessionDiff struct {
	BaseSource    string   `json:"base_source,omitempty"`
	CurrentSource string   `json:"current_source,omitempty"`
	NewHosts      []string `json:"new_hosts,omitempty"`
	RemovedHosts  []string `json:"removed_hosts,omitempty"`
	NewPorts      []string `json:"new_ports,omitempty"`
	RemovedPorts  []string `json:"removed_ports,omitempty"`
	NewJA3        []string `json:"new_ja3,omitempty"`
	RemovedJA3    []string `json:"removed_ja3,omitempty"`
	NewJA4        []string `json:"new_ja4,omitempty"`
	RemovedJA4    []string `json:"removed_ja4,omitempty"`
	PacketDelta   int      `json:"packet_delta"`
	FindingDelta  int      `json:"finding_delta"`
}

// DiffSessions compares two saved Record snapshots and reports newly observed
// and removed hosts, open ports, TLS JA3/JA4 fingerprints, and packet/finding deltas.
func DiffSessions(base, current Record) SessionDiff {
	baseHosts := toStringSet(base.Payload["hosts"])
	currHosts := toStringSet(current.Payload["hosts"])

	basePorts := toStringSet(base.Payload["open_ports"])
	currPorts := toStringSet(current.Payload["open_ports"])

	baseJA3 := toStringSet(base.Payload["ja3"])
	currJA3 := toStringSet(current.Payload["ja3"])

	baseJA4 := toStringSet(base.Payload["ja4"])
	currJA4 := toStringSet(current.Payload["ja4"])

	return SessionDiff{
		BaseSource:    base.Source,
		CurrentSource: current.Source,
		NewHosts:      setDiff(currHosts, baseHosts),
		RemovedHosts:  setDiff(baseHosts, currHosts),
		NewPorts:      setDiff(currPorts, basePorts),
		RemovedPorts:  setDiff(basePorts, currPorts),
		NewJA3:        setDiff(currJA3, baseJA3),
		RemovedJA3:    setDiff(baseJA3, currJA3),
		NewJA4:        setDiff(currJA4, baseJA4),
		RemovedJA4:    setDiff(baseJA4, currJA4),
		PacketDelta:   toInt(current.Payload["packets"]) - toInt(base.Payload["packets"]),
		FindingDelta:  toInt(current.Payload["findings"]) - toInt(base.Payload["findings"]),
	}
}

func toStringSet(v interface{}) map[string]bool {
	out := make(map[string]bool)
	switch s := v.(type) {
	case []string:
		for _, item := range s {
			out[item] = true
		}
	case []interface{}:
		for _, item := range s {
			if str, ok := item.(string); ok {
				out[str] = true
			}
		}
	}
	return out
}

func setDiff(a, b map[string]bool) []string {
	var diff []string
	for k := range a {
		if !b[k] {
			diff = append(diff, k)
		}
	}
	sort.Strings(diff)
	return diff
}

func toInt(v interface{}) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	return 0
}
