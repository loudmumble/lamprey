package probe

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts("80,443,8000-8002,80")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{80, 443, 8000, 8001, 8002}
	if len(ports) != len(want) {
		t.Fatalf("got %v want %v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Errorf("got %v want %v", ports, want)
		}
	}
	if _, err := ParsePorts("99999"); err == nil {
		t.Error("expected error for out-of-range port")
	}
	if _, err := ParsePorts("50-10"); err == nil {
		t.Error("expected error for reversed range")
	}
}

func TestScanPortsAgainstListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			fmt.Fprint(c, "220 test-banner ready\r\n")
			c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	// A definitely-closed port: bind then close.
	tmp, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := tmp.Addr().(*net.TCPAddr).Port
	tmp.Close()

	res := ScanPorts(context.Background(), "127.0.0.1",
		[]int{openPort, closedPort}, Config{Timeout: time.Second, GrabBanner: true})

	byPort := map[int]PortResult{}
	for _, r := range res {
		byPort[r.Port] = r
	}
	if !byPort[openPort].Open {
		t.Errorf("expected open port %d to be open", openPort)
	}
	if byPort[closedPort].Open {
		t.Errorf("expected closed port %d to be closed", closedPort)
	}
	if byPort[openPort].Banner == "" {
		t.Error("expected a banner from the open port")
	}
}

func TestDiscoverHostsLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	hosts, err := DiscoverHosts(context.Background(), "127.0.0.1/32", []int{port}, Config{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0] != "127.0.0.1" {
		t.Errorf("expected [127.0.0.1], got %v", hosts)
	}
}

func TestServiceName(t *testing.T) {
	if ServiceName(443) != "https" {
		t.Errorf("expected https, got %q", ServiceName(443))
	}
}
