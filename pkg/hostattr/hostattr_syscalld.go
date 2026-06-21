//go:build linux && syscalld

package hostattr

import (
	"context"
	"sync"
	"time"

	"github.com/loudmumble/syscalld/core"
	"github.com/loudmumble/syscalld/sensors"
)

// Attributor maps live flow 5-tuples to the owning process using syscalld's
// network sensor (/proc/net + socket-inode→PID attribution, or eBPF as root).
type Attributor struct {
	sensor *sensors.NetworkSensor
	mu     sync.RWMutex
	table  map[string]Proc
	stop   chan struct{}
}

// New creates a syscalld-backed attributor.
func New() *Attributor {
	return &Attributor{
		sensor: sensors.NewNetworkSensor(),
		table:  make(map[string]Proc),
		stop:   make(chan struct{}),
	}
}

// Available reports that real attribution is compiled in.
func (a *Attributor) Available() bool { return true }

// Start begins polling the network sensor and updating the attribution table.
func (a *Attributor) Start(ctx context.Context) error {
	a.sensor.Start(&core.SensorFilter{})
	go a.loop(ctx)
	return nil
}

func (a *Attributor) loop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.stop:
			return
		case <-t.C:
			for _, ev := range a.sensor.Poll() {
				if ne, ok := ev.(*core.NetworkEvent); ok {
					a.ingest(ne)
				}
			}
		}
	}
}

// ingest records both directions of a network event in the table.
func (a *Attributor) ingest(ne *core.NetworkEvent) {
	p := Proc{PID: ne.PID, Comm: ne.Comm, UID: ne.UID}
	a.mu.Lock()
	a.table[flowKey(ne.SAddr, ne.SPort, ne.DAddr, ne.DPort)] = p
	a.table[flowKey(ne.DAddr, ne.DPort, ne.SAddr, ne.SPort)] = p
	a.mu.Unlock()
}

// Lookup returns the owning process for a flow (tries both directions).
func (a *Attributor) Lookup(srcIP string, srcPort int, dstIP string, dstPort int) (Proc, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if p, ok := a.table[flowKey(srcIP, srcPort, dstIP, dstPort)]; ok {
		return p, true
	}
	if p, ok := a.table[flowKey(dstIP, dstPort, srcIP, srcPort)]; ok {
		return p, true
	}
	return Proc{}, false
}

// Stop halts polling.
func (a *Attributor) Stop() {
	close(a.stop)
	a.sensor.Stop()
}
