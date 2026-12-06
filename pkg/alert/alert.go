// Package alert turns Lamprey findings into alert events and emits them to
// operational sinks: newline-delimited JSON, ArcSight CEF, QRadar LEEF, RFC 5424
// syslog lines, a local file, or an HTTP webhook. Pure stdlib — no external deps.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Event is a normalized alert.
type Event struct {
	Time     time.Time         `json:"time"`
	Category string            `json:"category"` // credential, anomaly, ids, dns, ioc
	Severity string            `json:"severity"` // critical, high, medium, low, info
	Name     string            `json:"name"`
	Message  string            `json:"message"`
	Src      string            `json:"src,omitempty"`
	Dst      string            `json:"dst,omitempty"`
	Fields   map[string]string `json:"fields,omitempty"`
}

const (
	vendor  = "Lamprey"
	product = "lamprey"
	version = "2.0"
)

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// JSONL renders the event as a single JSON line.
func (e Event) JSONL() string {
	b, _ := json.Marshal(e)
	return string(b)
}

func cefSeverity(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 10
	case "high":
		return 8
	case "medium":
		return 5
	case "low":
		return 2
	default:
		return 0
	}
}

func cefEscape(s string) string {
	return strings.NewReplacer("\\", "\\\\", "|", "\\|", "=", "\\=", "\r", " ", "\n", " ").Replace(s)
}

func cefKey(k string) string {
	return strings.NewReplacer(" ", "_", "\t", "_", "\r", "", "\n", "", "=", "_", "|", "_", "\\", "_").Replace(k)
}

// CEF renders the event in ArcSight Common Event Format.
func (e Event) CEF() string {
	ext := []string{}
	if e.Src != "" {
		ext = append(ext, "src="+cefEscape(e.Src))
	}
	if e.Dst != "" {
		ext = append(ext, "dst="+cefEscape(e.Dst))
	}
	ext = append(ext, "cat="+cefEscape(e.Category))
	for _, k := range sortedKeys(e.Fields) {
		ext = append(ext, cefKey(k)+"="+cefEscape(e.Fields[k]))
	}
	name := e.Name
	if name == "" {
		name = e.Message
	}
	return fmt.Sprintf("CEF:0|%s|%s|%s|%s|%s|%d|%s",
		vendor, product, version, cefEscape(e.Category), cefEscape(name),
		cefSeverity(e.Severity), strings.Join(ext, " "))
}

func leefHeaderEscape(s string) string {
	return strings.NewReplacer("|", " ", "\t", " ", "\r", " ", "\n", " ").Replace(s)
}

func leefValueEscape(s string) string {
	return strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(s)
}

// LEEF renders the event in QRadar LEEF 2.0 (tab-delimited attributes).
func (e Event) LEEF() string {
	attrs := []string{
		"cat=" + leefValueEscape(e.Category),
		"sev=" + leefValueEscape(e.Severity),
	}
	if e.Src != "" {
		attrs = append(attrs, "src="+leefValueEscape(e.Src))
	}
	if e.Dst != "" {
		attrs = append(attrs, "dst="+leefValueEscape(e.Dst))
	}
	if e.Message != "" {
		attrs = append(attrs, "msg="+leefValueEscape(e.Message))
	}
	for _, k := range sortedKeys(e.Fields) {
		attrs = append(attrs, leefHeaderEscape(k)+"="+leefValueEscape(e.Fields[k]))
	}
	eventID := e.Name
	if eventID == "" {
		eventID = e.Category
	}
	return fmt.Sprintf("LEEF:2.0|%s|%s|%s|%s|\t|%s",
		vendor, product, version, leefHeaderEscape(eventID), strings.Join(attrs, "\t"))
}

func syslogSeverity(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 2
	case "high":
		return 3
	case "medium":
		return 4
	case "low":
		return 5
	default:
		return 6
	}
}

func syslogToken(s string) string {
	s = strings.NewReplacer(" ", "_", "\t", "_", "\r", "", "\n", "").Replace(strings.TrimSpace(s))
	if s == "" {
		return "-"
	}
	return s
}

func syslogMsg(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// Syslog renders an RFC 5424 syslog line (facility local0).
func (e Event) Syslog(hostname string) string {
	const facility = 16 // local0
	pri := facility*8 + syslogSeverity(e.Severity)
	ts := e.Time.UTC().Format(time.RFC3339)
	if e.Time.IsZero() {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	hostname = syslogToken(hostname)
	msg := e.Message
	if msg == "" {
		msg = e.Name
	}
	return fmt.Sprintf("<%d>1 %s %s %s - %s - %s", pri, ts, hostname, product, syslogToken(e.Category), syslogMsg(msg))
}

// Format encodes an event in the named format.
func Format(format string, e Event) string {
	switch strings.ToLower(format) {
	case "cef":
		return e.CEF()
	case "leef":
		return e.LEEF()
	case "syslog":
		return e.Syslog("")
	default:
		return e.JSONL()
	}
}

// Sink consumes events.
type Sink interface {
	Emit(Event) error
}

// WriterSink writes formatted events to an io.Writer (file, stdout, syslog conn).
type WriterSink struct {
	W      io.Writer
	Format string
}

// Emit formats and writes the event followed by a newline.
func (s *WriterSink) Emit(e Event) error {
	_, err := io.WriteString(s.W, Format(s.Format, e)+"\n")
	return err
}

func isBlockedWebhookIP(ip net.IP, blockLoopback bool) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	// Block AWS/GCP/Azure IPv6 metadata address fd00:ec2::254
	if ip.Equal(net.ParseIP("fd00:ec2::254")) {
		return true
	}
	if blockLoopback && ip.IsLoopback() {
		return true
	}
	return false
}

func safeWebhookClient(blockLoopback bool) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ipAddr := range ips {
				if isBlockedWebhookIP(ipAddr.IP, blockLoopback) {
					return nil, fmt.Errorf("webhook: blocked destination IP %s", ipAddr.IP)
				}
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("webhook: no IP resolved for %s", host)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return fmt.Errorf("webhook: redirects are disabled")
		},
	}
}

// WebhookSink POSTs each event as JSON to a URL.
type WebhookSink struct {
	URL           string
	Client        *http.Client
	BlockLoopback bool

	clientMu            sync.Mutex
	defaultClient       *http.Client
	defaultClientLocked bool
}

// NewWebhookSink creates a webhook sink with a default 5s-timeout SSRF-hardened client.
func NewWebhookSink(rawURL string) *WebhookSink {
	return &WebhookSink{URL: rawURL}
}

// Emit POSTs the event as JSON.
func (s *WebhookSink) Emit(e Event) error {
	u, err := url.Parse(s.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("webhook: invalid URL %q (only http/https allowed)", s.URL)
	}
	client := s.Client
	if client == nil {
		s.clientMu.Lock()
		if s.defaultClient == nil || s.defaultClientLocked != s.BlockLoopback {
			s.defaultClient = safeWebhookClient(s.BlockLoopback)
			s.defaultClientLocked = s.BlockLoopback
		}
		client = s.defaultClient
		s.clientMu.Unlock()
	}
	body, _ := json.Marshal(e)
	req, err := http.NewRequest(http.MethodPost, s.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %d", resp.StatusCode)
	}
	return nil
}

// EmitAll sends every event to the sink, returning the first error.
func EmitAll(sink Sink, events []Event) error {
	for _, e := range events {
		if err := sink.Emit(e); err != nil {
			return err
		}
	}
	return nil
}
