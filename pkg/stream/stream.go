// Package stream provides a WebSocket-based streaming server for
// real-time traffic analysis output to browser dashboards or consumers.
package stream

import (
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	defaultMaxMessageLog = 10_000
	wsSendQueueSize      = 256
	wsMaxReadBytes       = 64 * 1024
	wsWriteTimeout       = 5 * time.Second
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

type wsConnState struct {
	conn   *websocket.Conn
	send   chan []byte
	mu     sync.RWMutex
	subs   map[string]bool
	closed bool
}

func (c *wsConnState) isSubscribed(event string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.subs) == 0 {
		return true
	}
	return c.subs[event]
}

func (c *wsConnState) enqueue(msg []byte) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return
	}
	select {
	case c.send <- msg:
	default:
		// Slow client queue full: drop message rather than stalling capture.
	}
}

func (c *wsConnState) closeSend() {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.send)
	}
	c.mu.Unlock()
}

type wsControlMsg struct {
	Action string   `json:"action"` // "subscribe" | "unsubscribe"
	Events []string `json:"events"`
}

// StreamServer is a WebSocket-based streaming server.
type StreamServer struct {
	Host            string
	Port            int
	AuthToken       string   // optional bearer token required on /ws upgrade
	TLSCertFile     string   // optional TLS certificate file (enables wss://)
	TLSKeyFile      string   // optional TLS private key file
	AllowedOrigins  []string // optional explicit origin allowlist
	ReplayOnConnect bool     // replay buffered messageLog to newly connected clients
	MaxMessageLog   int
	clients         map[string]*WSClient
	messageLog      []*WSMessage
	running         bool
	wsConns         map[*websocket.Conn]*wsConnState
	eventsBroadcast int
	server          *http.Server
	mu              sync.Mutex
}

// NewStreamServer creates a new streaming server.
func NewStreamServer(host string, port int) *StreamServer {
	return &StreamServer{
		Host:          host,
		Port:          port,
		MaxMessageLog: defaultMaxMessageLog,
		clients:       make(map[string]*WSClient),
		wsConns:       make(map[*websocket.Conn]*wsConnState),
	}
}

func (s *StreamServer) checkOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		// Non-browser clients (CLI, websocat, Go dialer) omit Origin.
		return true
	}
	for _, allowed := range s.AllowedOrigins {
		if strings.EqualFold(allowed, origin) {
			return true
		}
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	// Only loopback page origins (or the explicit allowlist above) may connect
	// from a browser. Origin == Host is deliberately NOT trusted: under DNS
	// rebinding an attacker's page has Origin http://evil.example:8765 and the
	// browser sends Host: evil.example:8765, so that check would admit a
	// cross-site WebSocket hijack of a localhost-bound server.
	host := u.Hostname()
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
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

// ReplayCoverage reports how many events the replay buffer holds and how many
// have been broadcast in total. When buffered < total, clients that connect
// now will not see the earliest events.
func (s *StreamServer) ReplayCoverage() (buffered, total int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.messageLog), s.eventsBroadcast
}

// Broadcast sends a message to all subscribed clients without holding the
// server mutex across blocking network writes.
func (s *StreamServer) Broadcast(message *WSMessage) []string {
	jsonBytes := []byte(message.ToJSON())

	s.mu.Lock()
	maxLog := s.MaxMessageLog
	if maxLog <= 0 {
		maxLog = defaultMaxMessageLog
	}
	s.messageLog = append(s.messageLog, message)
	if len(s.messageLog) > maxLog {
		s.messageLog = s.messageLog[len(s.messageLog)-maxLog:]
	}
	s.eventsBroadcast++
	var recipients []string
	for cid, client := range s.clients {
		if client.IsSubscribed(message.Event) {
			client.MessageCount++
			recipients = append(recipients, cid)
		}
	}
	conns := make([]*wsConnState, 0, len(s.wsConns))
	for _, st := range s.wsConns {
		conns = append(conns, st)
	}
	s.mu.Unlock()

	for _, st := range conns {
		if !st.isSubscribed(message.Event) {
			continue
		}
		st.enqueue(jsonBytes)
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

func (s *StreamServer) checkAuth(r *http.Request) bool {
	if s.AuthToken == "" {
		return true
	}
	var got string
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		got = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	} else if q := r.URL.Query().Get("token"); q != "" {
		got = q
	}
	return len(got) == len(s.AuthToken) &&
		subtle.ConstantTimeCompare([]byte(got), []byte(s.AuthToken)) == 1
}

func (s *StreamServer) wsHandler(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	up := websocket.Upgrader{
		CheckOrigin: s.checkOrigin,
	}
	conn, err := up.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade error: %v", err)
		return
	}
	conn.SetReadLimit(wsMaxReadBytes)

	st := &wsConnState{
		conn: conn,
		send: make(chan []byte, wsSendQueueSize),
		subs: make(map[string]bool),
	}

	s.mu.Lock()
	s.wsConns[conn] = st
	var replay [][]byte
	if s.ReplayOnConnect && len(s.messageLog) > 0 {
		replay = make([][]byte, 0, len(s.messageLog))
		for _, m := range s.messageLog {
			replay = append(replay, []byte(m.ToJSON()))
		}
	}
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for msg := range st.send {
			_ = conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				_ = conn.Close()
				return
			}
		}
	}()

	for _, msg := range replay {
		st.enqueue(msg)
	}

	defer func() {
		s.mu.Lock()
		delete(s.wsConns, conn)
		s.mu.Unlock()
		st.closeSend()
		<-done
		_ = conn.Close()
	}()

	for {
		_, payload, err := conn.ReadMessage()
		if err != nil {
			break
		}
		var ctrl wsControlMsg
		if json.Unmarshal(payload, &ctrl) == nil && len(ctrl.Events) > 0 {
			st.mu.Lock()
			switch strings.ToLower(ctrl.Action) {
			case "subscribe":
				for _, ev := range ctrl.Events {
					st.subs[ev] = true
				}
			case "unsubscribe":
				for _, ev := range ctrl.Events {
					delete(st.subs, ev)
				}
			}
			st.mu.Unlock()
		}
	}
}

// Start starts the WebSocket server in a background goroutine.
func (s *StreamServer) Start() map[string]interface{} {
	if (s.TLSCertFile != "") != (s.TLSKeyFile != "") {
		err := fmt.Errorf("both tls cert and key files must be specified together")
		log.Printf("StreamServer TLS config error: %v", err)
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
		info := s.GetServerInfo()
		info["error"] = err.Error()
		return info
	}

	useTLS := s.TLSCertFile != "" && s.TLSKeyFile != ""
	var tlsCert tls.Certificate
	if useTLS {
		var err error
		tlsCert, err = tls.LoadX509KeyPair(s.TLSCertFile, s.TLSKeyFile)
		if err != nil {
			log.Printf("StreamServer TLS load error: %v", err)
			s.mu.Lock()
			s.running = false
			s.mu.Unlock()
			info := s.GetServerInfo()
			info["error"] = err.Error()
			return info
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", s.wsHandler)

	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("StreamServer bind error on %s: %v", addr, err)
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
		info := s.GetServerInfo()
		info["error"] = err.Error()
		return info
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if useTLS {
		srv.TLSConfig = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{tlsCert},
		}
	}

	s.mu.Lock()
	s.server = srv
	s.running = true
	s.mu.Unlock()

	go func() {
		var serveErr error
		if useTLS {
			serveErr = srv.ServeTLS(ln, "", "")
		} else {
			serveErr = srv.Serve(ln)
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			log.Printf("StreamServer error: %v", serveErr)
		}
	}()

	return s.GetServerInfo()
}

// Stop stops the WebSocket server.
func (s *StreamServer) Stop() map[string]interface{} {
	s.mu.Lock()
	s.running = false
	srv := s.server
	s.server = nil
	conns := make([]*websocket.Conn, 0, len(s.wsConns))
	for conn := range s.wsConns {
		conns = append(conns, conn)
	}
	s.wsConns = make(map[*websocket.Conn]*wsConnState)
	s.clients = make(map[string]*WSClient)
	s.mu.Unlock()

	if srv != nil {
		_ = srv.Close()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}

	return s.GetServerInfo()
}
