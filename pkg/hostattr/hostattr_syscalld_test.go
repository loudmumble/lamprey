//go:build linux && syscalld

package hostattr

import (
	"testing"

	"github.com/loudmumble/syscalld/core"
)

func TestIngestAndLookup(t *testing.T) {
	a := New()
	ne := &core.NetworkEvent{
		KernelEvent: core.KernelEvent{PID: 1234, Comm: "curl", UID: 1000},
		SAddr:       "10.0.0.5", SPort: 50000,
		DAddr: "1.2.3.4", DPort: 443,
	}
	a.ingest(ne)

	p, ok := a.Lookup("10.0.0.5", 50000, "1.2.3.4", 443)
	if !ok || p.PID != 1234 || p.Comm != "curl" || p.UID != 1000 {
		t.Fatalf("forward lookup wrong: %+v ok=%v", p, ok)
	}
	// Reverse direction (server->client packet) must also attribute.
	if _, ok := a.Lookup("1.2.3.4", 443, "10.0.0.5", 50000); !ok {
		t.Error("reverse-direction lookup failed")
	}
	// Unknown flow.
	if _, ok := a.Lookup("9.9.9.9", 1, "8.8.8.8", 2); ok {
		t.Error("unexpected match for unknown flow")
	}
}

func TestAvailableTrueWhenTagged(t *testing.T) {
	if !New().Available() {
		t.Error("expected Available()==true under -tags syscalld")
	}
}
