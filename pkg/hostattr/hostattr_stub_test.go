//go:build !(linux && syscalld)

package hostattr

import (
	"context"
	"testing"
)

func TestStubUnavailable(t *testing.T) {
	a := New()
	if a.Available() {
		t.Error("stub attributor should report Available()==false")
	}
	if err := a.Start(context.Background()); err != nil {
		t.Errorf("stub Start should be a no-op, got %v", err)
	}
	if _, ok := a.Lookup("1.1.1.1", 1, "2.2.2.2", 2); ok {
		t.Error("stub Lookup should never match")
	}
	a.Stop()
}

func TestProcString(t *testing.T) {
	p := Proc{PID: 42, Comm: "sshd", UID: 0}
	if p.String() != "sshd[42] uid=0" {
		t.Errorf("Proc.String wrong: %q", p.String())
	}
}
