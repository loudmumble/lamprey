//go:build linux

package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// liveReadTimeout bounds each blocking read so a cancelled context (Ctrl-C,
// --duration) is honoured within this interval even on a silent interface.
// Closing a raw socket from another goroutine does not wake a thread that is
// already blocked in recvfrom(2), so polling with a receive timeout is required.
const liveReadTimeout = 250 * time.Millisecond

// liveSnapLen is the per-packet capture buffer size.
const liveSnapLen = 262144

// StartLiveCapture starts a live capture on the specified interface using a raw
// AF_PACKET socket (pure Go, no libpcap) and invokes callback for each parsed
// packet until the process is stopped. Linux-only.
func (pc *PacketCapture) StartLiveCapture(iface string, callback func(*ParsedPacket)) error {
	return pc.StartLiveCaptureCtx(context.Background(), iface, func(p *ParsedPacket) bool {
		callback(p)
		return true
	})
}

// StartLiveCaptureCtx is a stoppable live capture (no kernel filter).
func (pc *PacketCapture) StartLiveCaptureCtx(ctx context.Context, iface string, cb func(*ParsedPacket) bool) error {
	return pc.StartLiveCaptureCtxBPF(ctx, iface, nil, cb)
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// StartLiveCaptureCtxBPF is a stoppable live capture that, when prog is
// non-empty, attaches a classic BPF program to the socket for in-kernel
// filtering (non-matching packets never cross to userspace). It returns nil
// when ctx is cancelled or cb returns false. Linux-only.
func (pc *PacketCapture) StartLiveCaptureCtxBPF(ctx context.Context, iface string, prog []bpf.RawInstruction, cb func(*ParsedPacket) bool) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("open interface %s: %w", iface, err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("open interface %s: %w", iface, err)
	}
	defer unix.Close(fd)

	// Attach the kernel filter before binding so no unfiltered packet is queued.
	if len(prog) > 0 {
		filters := make([]unix.SockFilter, len(prog))
		for i, ins := range prog {
			filters[i] = unix.SockFilter{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
		}
		fprog := unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]}
		if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
			return fmt.Errorf("attach BPF filter: %w", err)
		}
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		return fmt.Errorf("bind interface %s: %w", iface, err)
	}
	tv := unix.NsecToTimeval(liveReadTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return fmt.Errorf("set read timeout: %w", err)
	}

	// On loopback the kernel hands every frame to packet sockets twice (once as
	// PACKET_OUTGOING, once as PACKET_HOST); keep only the inbound copy, as
	// libpcap does, so each packet is analysed and written exactly once.
	isLoopback := ifi.Flags&net.FlagLoopback != 0

	buf := make([]byte, liveSnapLen)
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read packet: %w", err)
		}
		if isLoopback {
			if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
				continue
			}
		}
		if n <= 0 {
			continue
		}
		if n > len(buf) {
			n = len(buf)
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		ts := float64(time.Now().UnixNano()) / 1_000_000_000.0
		if !cb(pc.parsePacket(data, ts)) {
			return nil
		}
	}
}
