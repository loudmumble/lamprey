//go:build !(linux && syscalld)

package hostattr

import "context"

// Attributor is the no-op attributor used when the syscalld integration is not
// compiled in (default build, or non-Linux). Build with `-tags syscalld` on
// Linux to enable real process attribution.
type Attributor struct{}

// New returns a stub attributor.
func New() *Attributor { return &Attributor{} }

// Available reports that real attribution is NOT compiled in.
func (a *Attributor) Available() bool { return false }

// Start is a no-op.
func (a *Attributor) Start(ctx context.Context) error { return nil }

// Lookup always reports "not found".
func (a *Attributor) Lookup(srcIP string, srcPort int, dstIP string, dstPort int) (Proc, bool) {
	return Proc{}, false
}

// Stop is a no-op.
func (a *Attributor) Stop() {}
