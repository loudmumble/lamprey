package stream

import (
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// freePort returns an available TCP port.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestBroadcastReachesConnectedClient proves the end-to-end WebSocket path: a
// real client connects, the server broadcasts, and the client receives the JSON.
func TestBroadcastReachesConnectedClient(t *testing.T) {
	port := freePort(t)
	s := NewStreamServer("127.0.0.1", port)
	s.Start()
	defer s.Stop()

	// Wait for the listener to come up.
	url := fmt.Sprintf("ws://127.0.0.1:%d/ws", port)
	var conn *websocket.Conn
	var err error
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, _, err = websocket.DefaultDialer.Dial(url, nil)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	// Give the server a moment to register the connection.
	time.Sleep(50 * time.Millisecond)

	s.Broadcast(&WSMessage{
		Event:     "packet",
		Data:      map[string]interface{}{"protocol": "http", "src_ip": "1.1.1.1"},
		Timestamp: 123.0,
	})

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, raw, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	var msg WSMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if msg.Event != "packet" || msg.Data["protocol"] != "http" {
		t.Errorf("unexpected message: %+v", msg)
	}
}
