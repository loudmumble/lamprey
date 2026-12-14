//go:build linux

package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
	"unsafe"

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
	// Kernel receive timestamps, so queueing delay in userspace does not
	// distort saved captures or timing-based anomaly detection.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1); err != nil {
		return fmt.Errorf("enable socket timestamps: %w", err)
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
	oob := make([]byte, unix.CmsgSpace(int(unsafe.Sizeof(unix.Timespec{}))))
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, oobn, _, from, err := unix.Recvmsg(fd, buf, oob, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read packet: %w", err)
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); ok {
			// Frames queued between socket() and bind() may come from any
			// interface; only accept the requested one.
			if ll.Ifindex != ifi.Index {
				continue
			}
			if isLoopback && ll.Pkttype == unix.PACKET_OUTGOING {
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
		ts := kernelTimestamp(oob[:oobn])
		if !cb(pc.parsePacket(data, ts)) {
			return nil
		}
	}
}

// kernelTimestamp extracts the SO_TIMESTAMPNS receive time from a control
// message buffer, falling back to the current time when it is absent.
func kernelTimestamp(oob []byte) float64 {
	if msgs, err := unix.ParseSocketControlMessage(oob); err == nil {
		for _, m := range msgs {
			if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_TIMESTAMPNS &&
				len(m.Data) >= int(unsafe.Sizeof(unix.Timespec{})) {
				t := *(*unix.Timespec)(unsafe.Pointer(&m.Data[0]))
				return float64(t.Sec) + float64(t.Nsec)/1e9
			}
		}
	}
	return float64(time.Now().UnixNano()) / 1e9
}
