//go:build linux && syscalld

package hostattr

import (
	"context"
	"sync"
	"time"

	"github.com/loudmumble/syscalld/core"
	"github.com/loudmumble/syscalld/sensors"
)

const maxAttrEntries = 20_000

// Attributor maps live flow 5-tuples to the owning process using syscalld's
// network sensor (/proc/net + socket-inode→PID attribution, or eBPF as root).
type Attributor struct {
	sensor    *sensors.NetworkSensor
	mu        sync.RWMutex
	table     map[string]Proc
	order     []string
	stop      chan struct{}
	stopOnce  sync.Once
	startOnce sync.Once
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
	var startErr error
	a.startOnce.Do(func() {
		a.sensor.Start(&core.SensorFilter{})
		go a.loop(ctx)
	})
	return startErr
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
	// PID 0 means the sensor saw the socket but could not resolve its owner
	// (e.g. the /proc fallback when eBPF is unavailable); recording it would
	// label flows "proc=[0]" as if attributed to the kernel.
	if ne.PID == 0 {
		return
	}
	p := Proc{PID: ne.PID, Comm: ne.Comm, UID: ne.UID}
	k1 := flowKey(ne.SAddr, ne.SPort, ne.DAddr, ne.DPort)
	k2 := flowKey(ne.DAddr, ne.DPort, ne.SAddr, ne.SPort)
	a.mu.Lock()
	for _, k := range []string{k1, k2} {
		if _, exists := a.table[k]; !exists {
			if len(a.table) >= maxAttrEntries && len(a.order) > 0 {
				oldest := a.order[0]
				a.order = a.order[1:]
				delete(a.table, oldest)
			}
			a.order = append(a.order, k)
		}
		a.table[k] = p
	}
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

// Stop halts polling. Safe to call multiple times.
func (a *Attributor) Stop() {
	a.stopOnce.Do(func() {
		close(a.stop)
		a.sensor.Stop()
	})
}
