package stream

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestWSMessageToJSON(t *testing.T) {
	msg := &WSMessage{
		Event:     "packet",
		Data:      map[string]interface{}{"src_ip": "1.1.1.1"},
		Timestamp: 1000.5,
	}
	jsonStr := msg.ToJSON()
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(jsonStr), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed["event"] != "packet" {
		t.Errorf("expected event=packet, got %v", parsed["event"])
	}
}

func TestWSMessageFromJSON(t *testing.T) {
	jsonStr := `{"event":"alert","data":{"type":"anomaly"},"timestamp":1234.5}`
	msg, err := WSMessageFromJSON(jsonStr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if msg.Event != "alert" {
		t.Errorf("expected event=alert, got %s", msg.Event)
	}
	if msg.Timestamp != 1234.5 {
		t.Errorf("expected timestamp=1234.5, got %f", msg.Timestamp)
	}
}

func TestWSMessageFromJSONInvalid(t *testing.T) {
	_, err := WSMessageFromJSON("not json")
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestWSMessageRoundtrip(t *testing.T) {
	original := &WSMessage{
		Event:     "credential",
		Data:      map[string]interface{}{"severity": "critical"},
		Timestamp: 9999.99,
	}
	jsonStr := original.ToJSON()
	parsed, err := WSMessageFromJSON(jsonStr)
	if err != nil {
		t.Fatalf("roundtrip error: %v", err)
	}
	if parsed.Event != original.Event {
		t.Errorf("event mismatch: %s vs %s", original.Event, parsed.Event)
	}
}

func TestWSClientSubscribe(t *testing.T) {
	c := NewWSClient("client1")
	c.Subscribe("packet")
	c.Subscribe("alert")
	if !c.IsSubscribed("packet") {
		t.Error("expected subscribed to packet")
	}
	if !c.IsSubscribed("alert") {
		t.Error("expected subscribed to alert")
	}
	if c.IsSubscribed("other") {
		t.Error("should not be subscribed to 'other'")
	}
}

func TestWSClientUnsubscribe(t *testing.T) {
	c := NewWSClient("client1")
	c.Subscribe("packet")
	c.Unsubscribe("packet")
	// After unsubscribing, with 0 subscriptions, should be subscribed to all
	if !c.IsSubscribed("packet") {
		t.Error("with no subscriptions, should be subscribed to all")
	}
}

func TestWSClientNoSubscriptionsMeansAll(t *testing.T) {
	c := NewWSClient("client1")
	// No subscriptions = subscribed to everything
	if !c.IsSubscribed("anything") {
		t.Error("with no subscriptions, should be subscribed to all events")
	}
}

func TestStreamServerAddClient(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 0)
	c := s.AddClient("c1")
	if c.ClientID != "c1" {
		t.Errorf("expected c1, got %s", c.ClientID)
	}
	if s.GetClientCount() != 1 {
		t.Errorf("expected 1 client, got %d", s.GetClientCount())
	}
}

func TestStreamServerRemoveClient(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 0)
	s.AddClient("c1")
	removed := s.RemoveClient("c1")
	if !removed {
		t.Error("expected true for removing existing client")
	}
	if s.GetClientCount() != 0 {
		t.Errorf("expected 0 clients after removal, got %d", s.GetClientCount())
	}
}

func TestStreamServerRemoveNonexistent(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 0)
	removed := s.RemoveClient("nonexistent")
	if removed {
		t.Error("expected false for removing nonexistent client")
	}
}

func TestStreamServerBroadcast(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 0)
	s.AddClient("c1")
	s.AddClient("c2")
	msg := &WSMessage{Event: "packet", Data: map[string]interface{}{"test": true}}
	recipients := s.Broadcast(msg)
	if len(recipients) != 2 {
		t.Errorf("expected 2 recipients, got %d", len(recipients))
	}
}

func TestStreamServerBroadcastFiltered(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 0)
	c1 := s.AddClient("c1")
	c1.Subscribe("alert")
	s.AddClient("c2") // no subscriptions = subscribes to all

	msg := &WSMessage{Event: "packet"}
	recipients := s.Broadcast(msg)
	// c1 is subscribed to "alert" only, c2 has no subs (gets all)
	if len(recipients) != 1 {
		t.Errorf("expected 1 recipient, got %d", len(recipients))
	}
}

func TestStreamServerMessageLog(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 0)
	s.Broadcast(&WSMessage{Event: "a"})
	s.Broadcast(&WSMessage{Event: "b"})
	s.Broadcast(&WSMessage{Event: "c"})

	log := s.GetMessageLog(2)
	if len(log) != 2 {
		t.Errorf("expected 2 messages, got %d", len(log))
	}
	if log[0].Event != "b" || log[1].Event != "c" {
		t.Errorf("expected last 2 messages, got %v", log)
	}

	// Get all
	all := s.GetMessageLog(0)
	if len(all) != 3 {
		t.Errorf("expected 3 messages, got %d", len(all))
	}
}

func TestStreamServerInfo(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 9876)
	s.AddClient("c1")
	info := s.GetServerInfo()
	if info["host"] != "127.0.0.1" {
		t.Errorf("expected host=127.0.0.1, got %v", info["host"])
	}
	if info["port"] != 9876 {
		t.Errorf("expected port=9876, got %v", info["port"])
	}
	if info["clients"] != 1 {
		t.Errorf("expected clients=1, got %v", info["clients"])
	}
}

func TestStreamServerStartStop(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 0)
	info := s.Start()
	if info["running"] != true {
		t.Error("expected running=true after start")
	}
	time.Sleep(100 * time.Millisecond)

	stopInfo := s.Stop()
	if stopInfo["running"] != false {
		t.Error("expected running=false after stop")
	}
}

func TestStreamServerStatus(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 0)
	status := s.Status()
	if status["running"] != false {
		t.Error("expected running=false before start")
	}
}

func TestStreamServerConcurrentBroadcastAndDisconnect(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 0)
	srv := httptest.NewServer(http.HandlerFunc(s.wsHandler))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")

	stopBroadcast := make(chan struct{})
	var bwg sync.WaitGroup
	bwg.Add(1)
	go func() {
		defer bwg.Done()
		for i := 0; ; i++ {
			select {
			case <-stopBroadcast:
				return
			default:
				s.Broadcast(&WSMessage{Event: "packet", Data: map[string]interface{}{"seq": i}})
			}
		}
	}()

	var cwg sync.WaitGroup
	for i := 0; i < 6; i++ {
		cwg.Add(1)
		go func(id int) {
			defer cwg.Done()
			for j := 0; j < 5; j++ {
				conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
				if err != nil {
					t.Errorf("dial %d/%d: %v", id, j, err)
					return
				}
				_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
				_, _, _ = conn.ReadMessage()
				_ = conn.Close()
			}
		}(i)
	}
	cwg.Wait()
	close(stopBroadcast)
	bwg.Wait()
}

func TestStreamServerReplayOnConnect(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 0)
	s.ReplayOnConnect = true
	s.Broadcast(&WSMessage{Event: "packet", Data: map[string]interface{}{"id": 1}})
	s.Broadcast(&WSMessage{Event: "alert", Data: map[string]interface{}{"id": 2}})

	srv := httptest.NewServer(http.HandlerFunc(s.wsHandler))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var events []string
	for i := 0; i < 2; i++ {
		_, payload, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read replay %d: %v", i, err)
		}
		m, err := WSMessageFromJSON(string(payload))
		if err != nil {
			t.Fatalf("parse replay %d: %v", i, err)
		}
		events = append(events, m.Event)
	}
	if fmt.Sprint(events) != "[packet alert]" {
		t.Errorf("expected replayed [packet alert], got %v", events)
	}
}

func TestStreamServerTLSValidation(t *testing.T) {
	// Partial TLS config (cert without key) must fail synchronously.
	s := NewStreamServer("127.0.0.1", 0)
	s.TLSCertFile = "/nonexistent/cert.pem"
	info := s.Start()
	if info["error"] == nil || info["running"] != false {
		t.Fatalf("expected error for partial TLS config, got %+v", info)
	}

	// Nonexistent cert + key must fail synchronously.
	s2 := NewStreamServer("127.0.0.1", 0)
	s2.TLSCertFile = "/nonexistent/cert.pem"
	s2.TLSKeyFile = "/nonexistent/key.pem"
	info2 := s2.Start()
	if info2["error"] == nil || info2["running"] != false {
		t.Fatalf("expected error for invalid TLS files, got %+v", info2)
	}
}

func TestReplayCoverageReportsTruncation(t *testing.T) {
	s := NewStreamServer("127.0.0.1", 0)
	s.MaxMessageLog = 3
	for i := 0; i < 5; i++ {
		s.Broadcast(&WSMessage{Event: "packet"})
	}
	if buffered, total := s.ReplayCoverage(); buffered != 3 || total != 5 {
		t.Fatalf("ReplayCoverage = (%d, %d), want (3, 5)", buffered, total)
	}
}
