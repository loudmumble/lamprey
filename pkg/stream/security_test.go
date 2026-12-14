package stream

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestWSOriginRejectedAndSubscriptionFiltering(t *testing.T) {
	srv := NewStreamServer("127.0.0.1", 18771)
	info := srv.Start()
	if errStr, ok := info["error"]; ok {
		t.Fatalf("server failed to start: %v", errStr)
	}
	defer srv.Stop()

	wsURL := fmt.Sprintf("ws://127.0.0.1:%d/ws", srv.Port)

	// 1. Cross-site origin must be rejected (CSWSH protection)
	hdr := http.Header{"Origin": []string{"https://evil.example.com"}}
	if conn, resp, err := websocket.DefaultDialer.Dial(wsURL, hdr); err == nil {
		conn.Close()
		t.Fatalf("expected cross-site WebSocket upgrade to fail, got status %v", resp.StatusCode)
	}

	// 2. Localhost/empty origin succeeds and honors live subscription filtering
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	// Subscribe only to "alert" events
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"action":"subscribe","events":["alert"]}`)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)

	srv.Broadcast(&WSMessage{Event: "packet", Data: map[string]interface{}{"id": 1}})
	srv.Broadcast(&WSMessage{Event: "alert", Data: map[string]interface{}{"id": 2}})

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, msgBytes, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	m, err := WSMessageFromJSON(string(msgBytes))
	if err != nil {
		t.Fatal(err)
	}
	if m.Event != "alert" {
		t.Errorf("expected filtered 'alert' event, got %q", m.Event)
	}
}

// TestWSOriginDNSRebindingRejected verifies that an Origin whose host merely
// equals the request Host (the DNS-rebinding shape) is not trusted, while an
// explicitly allowlisted origin is.
func TestWSOriginDNSRebindingRejected(t *testing.T) {
	srv := NewStreamServer("127.0.0.1", 18772)
	srv.AllowedOrigins = []string{"https://dash.example:8443"}
	info := srv.Start()
	if errStr, ok := info["error"]; ok {
		t.Fatalf("server failed to start: %v", errStr)
	}
	defer srv.Stop()

	req := func(origin, host string) bool {
		r, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:18772/ws", nil)
		r.Host = host
		r.Header.Set("Origin", origin)
		return srv.checkOrigin(r)
	}
	if req("http://attacker.example:18772", "attacker.example:18772") {
		t.Fatal("Origin matching a rebinding Host header must be rejected")
	}
	if !req("http://localhost:3000", "127.0.0.1:18772") {
		t.Fatal("loopback origin should be allowed")
	}
	if !req("https://dash.example:8443", "127.0.0.1:18772") {
		t.Fatal("allowlisted origin should be allowed")
	}
}
