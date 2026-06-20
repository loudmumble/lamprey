// Package alert turns Lamprey findings into alert events and emits them to
// operational sinks: newline-delimited JSON, ArcSight CEF, QRadar LEEF, RFC 5424
// syslog lines, a local file, or an HTTP webhook. Pure stdlib — no external deps.
package alert

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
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
	return strings.NewReplacer("\\", "\\\\", "|", "\\|", "=", "\\=", "\n", " ").Replace(s)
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
		ext = append(ext, cefEscape(k)+"="+cefEscape(e.Fields[k]))
	}
	name := e.Name
	if name == "" {
		name = e.Message
	}
	return fmt.Sprintf("CEF:0|%s|%s|%s|%s|%s|%d|%s",
		vendor, product, version, cefEscape(e.Category), cefEscape(name),
		cefSeverity(e.Severity), strings.Join(ext, " "))
}

// LEEF renders the event in QRadar LEEF 2.0 (tab-delimited attributes).
func (e Event) LEEF() string {
	attrs := []string{
		"cat=" + e.Category,
		"sev=" + e.Severity,
	}
	if e.Src != "" {
		attrs = append(attrs, "src="+e.Src)
	}
	if e.Dst != "" {
		attrs = append(attrs, "dst="+e.Dst)
	}
	if e.Message != "" {
		attrs = append(attrs, "msg="+strings.ReplaceAll(e.Message, "\t", " "))
	}
	for _, k := range sortedKeys(e.Fields) {
		attrs = append(attrs, k+"="+e.Fields[k])
	}
	eventID := e.Name
	if eventID == "" {
		eventID = e.Category
	}
	return fmt.Sprintf("LEEF:2.0|%s|%s|%s|%s|\t|%s",
		vendor, product, version, eventID, strings.Join(attrs, "\t"))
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

// Syslog renders an RFC 5424 syslog line (facility local0).
func (e Event) Syslog(hostname string) string {
	const facility = 16 // local0
	pri := facility*8 + syslogSeverity(e.Severity)
	ts := e.Time.UTC().Format(time.RFC3339)
	if e.Time.IsZero() {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	if hostname == "" {
		hostname = "-"
	}
	msg := e.Message
	if msg == "" {
		msg = e.Name
	}
	return fmt.Sprintf("<%d>1 %s %s %s - %s - %s", pri, ts, hostname, product, e.Category, msg)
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

// WebhookSink POSTs each event as JSON to a URL.
type WebhookSink struct {
	URL    string
	Client *http.Client
}

// NewWebhookSink creates a webhook sink with a default 5s-timeout client.
func NewWebhookSink(url string) *WebhookSink {
	return &WebhookSink{URL: url, Client: &http.Client{Timeout: 5 * time.Second}}
}

// Emit POSTs the event as JSON.
func (s *WebhookSink) Emit(e Event) error {
	body, _ := json.Marshal(e)
	req, err := http.NewRequest(http.MethodPost, s.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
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
