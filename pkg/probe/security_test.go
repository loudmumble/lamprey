package probe

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestGrabBannerBoundedAgainstFlood(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Stream 1 MiB without any newline to test OOM protection
		chunk := make([]byte, 4096)
		for i := range chunk {
			chunk[i] = 'A'
		}
		for i := 0; i < 256; i++ {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	res := ScanPorts(ctx, "127.0.0.1", []int{addr.Port}, Config{
		Timeout:    time.Second,
		GrabBanner: true,
	})
	if len(res) != 1 || !res[0].Open {
		t.Fatalf("expected open port, got %+v", res)
	}
	if len(res[0].Banner) != 200 {
		t.Errorf("expected banner truncated to 200 bytes, got %d", len(res[0].Banner))
	}
}
