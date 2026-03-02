// Package stream provides a WebSocket-based streaming server for
// real-time traffic analysis output to browser dashboards or consumers.
package stream

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// WSMessage is a WebSocket message payload.
type WSMessage struct {
	Event     string                 `json:"event"`
	Data      map[string]interface{} `json:"data,omitempty"`
	Timestamp float64                `json:"timestamp,omitempty"`
}

// ToJSON serializes to JSON string.
func (m *WSMessage) ToJSON() string {
	data, _ := json.Marshal(m)
	return string(data)
}

// WSMessageFromJSON parses a WSMessage from a JSON string.
func WSMessageFromJSON(raw string) (*WSMessage, error) {
	var m WSMessage
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// WSClient represents a connected WebSocket client.
type WSClient struct {
	ClientID      string          `json:"client_id"`
	Subscriptions map[string]bool `json:"subscriptions"`
	MessageCount  int             `json:"message_count"`
}

// NewWSClient creates a new client.
func NewWSClient(clientID string) *WSClient {
	return &WSClient{
		ClientID:      clientID,
		Subscriptions: make(map[string]bool),
	}
}

// Subscribe adds an event subscription.
func (c *WSClient) Subscribe(event string) {
	c.Subscriptions[event] = true
}

// Unsubscribe removes an event subscription.
func (c *WSClient) Unsubscribe(event string) {
	delete(c.Subscriptions, event)
}

// IsSubscribed checks if client is subscribed to an event.
// No subscriptions = subscribed to all.
func (c *WSClient) IsSubscribed(event string) bool {
	if len(c.Subscriptions) == 0 {
		return true
	}
	return c.Subscriptions[event]
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// StreamServer is a WebSocket-based streaming server.
type StreamServer struct {
	Host            string
	Port            int
	clients         map[string]*WSClient
	messageLog      []*WSMessage
	running         bool
	wsConns         map[*websocket.Conn]bool
	eventsBroadcast int
	server          *http.Server
	mu              sync.Mutex
}

// NewStreamServer creates a new streaming server.
func NewStreamServer(host string, port int) *StreamServer {
	return &StreamServer{
		Host:    host,
		Port:    port,
		clients: make(map[string]*WSClient),
		wsConns: make(map[*websocket.Conn]bool),
	}
}

// AddClient registers a new logical client.
func (s *StreamServer) AddClient(clientID string) *WSClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	client := NewWSClient(clientID)
	s.clients[clientID] = client
	return client
}

// RemoveClient removes a client.
func (s *StreamServer) RemoveClient(clientID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.clients[clientID]; ok {
		delete(s.clients, clientID)
		return true
	}
	return false
}

// Broadcast sends a message to all subscribed clients.
func (s *StreamServer) Broadcast(message *WSMessage) []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.messageLog = append(s.messageLog, message)
	s.eventsBroadcast++
	var recipients []string
	for cid, client := range s.clients {
		if client.IsSubscribed(message.Event) {
			client.MessageCount++
			recipients = append(recipients, cid)
		}
	}

	// Send to real WebSocket connections
	jsonMsg := message.ToJSON()
	for conn := range s.wsConns {
		if err := conn.WriteMessage(websocket.TextMessage, []byte(jsonMsg)); err != nil {
			conn.Close()
			delete(s.wsConns, conn)
		}
	}

	return recipients
}

// GetClientCount returns number of logical clients.
func (s *StreamServer) GetClientCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.clients)
}

// GetMessageLog returns recent broadcast messages.
func (s *StreamServer) GetMessageLog(limit int) []*WSMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > len(s.messageLog) {
		limit = len(s.messageLog)
	}
	start := len(s.messageLog) - limit
	if start < 0 {
		start = 0
	}
	result := make([]*WSMessage, len(s.messageLog[start:]))
	copy(result, s.messageLog[start:])
	return result
}

// GetServerInfo returns server configuration and status.
func (s *StreamServer) GetServerInfo() map[string]interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]interface{}{
		"host":           s.Host,
		"port":           s.Port,
		"clients":        len(s.clients),
		"total_messages": len(s.messageLog),
		"running":        s.running,
	}
}

// Status returns server status with WebSocket connection info.
func (s *StreamServer) Status() map[string]interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]interface{}{
		"running":           s.running,
		"port":              s.Port,
		"connected_clients": len(s.wsConns),
		"events_broadcast":  s.eventsBroadcast,
	}
}

func (s *StreamServer) wsHandler(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade error: %v", err)
		return
	}
	s.mu.Lock()
	s.wsConns[conn] = true
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.wsConns, conn)
		s.mu.Unlock()
		conn.Close()
	}()

	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			break
		}
	}
}

// Start starts the WebSocket server in a background goroutine.
func (s *StreamServer) Start() map[string]interface{} {
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", s.wsHandler)

	s.server = &http.Server{
		Addr:    fmt.Sprintf("%s:%d", s.Host, s.Port),
		Handler: mux,
	}

	go func() {
		if err := s.server.ListenAndServe(); err != http.ErrServerClosed {
			log.Printf("StreamServer error: %v", err)
		}
	}()

	// Give server time to bind
	time.Sleep(50 * time.Millisecond)
	return s.GetServerInfo()
}

// Stop stops the WebSocket server.
func (s *StreamServer) Stop() map[string]interface{} {
	s.mu.Lock()
	s.running = false
	s.mu.Unlock()

	if s.server != nil {
		s.server.Close()
		s.server = nil
	}

	s.mu.Lock()
	for conn := range s.wsConns {
		conn.Close()
	}
	s.wsConns = make(map[*websocket.Conn]bool)
	s.clients = make(map[string]*WSClient)
	s.mu.Unlock()

	return s.GetServerInfo()
}
