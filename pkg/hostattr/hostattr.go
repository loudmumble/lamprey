// Package hostattr attributes network flows to the owning host process by
// correlating Lamprey's 5-tuples with kernel/host telemetry from the syscalld
// sensor library (https://gitlab.loudmumble.com/loudmumble/syscalld).
//
// The syscalld dependency is OPTIONAL and behind a build tag: build with
// `-tags syscalld` (Linux) to enable real attribution; the default build uses a
// no-op stub so the binary stays dependency-light. See hostattr_syscalld.go and
// hostattr_stub.go.
package hostattr

import "fmt"

// Proc identifies the process that owns a connection.
type Proc struct {
	PID  int    `json:"pid"`
	Comm string `json:"comm"`
	UID  int    `json:"uid"`
}

// String renders "comm[pid] uid=N".
func (p Proc) String() string {
	return fmt.Sprintf("%s[%d] uid=%d", p.Comm, p.PID, p.UID)
}

// flowKey builds a directional key for the attribution table.
func flowKey(srcIP string, srcPort int, dstIP string, dstPort int) string {
	return fmt.Sprintf("%s:%d>%s:%d", srcIP, srcPort, dstIP, dstPort)
}
