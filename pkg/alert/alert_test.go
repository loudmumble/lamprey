package alert

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sampleEvent() Event {
	return Event{
		Time:     time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC),
		Category: "ids",
		Severity: "critical",
		Name:     "Log4Shell JNDI",
		Message:  "Log4j JNDI lookup detected",
		Src:      "10.0.0.5",
		Dst:      "10.0.0.9",
		Fields:   map[string]string{"offset": "9"},
	}
}

func TestJSONL(t *testing.T) {
	var e Event
	if err := json.Unmarshal([]byte(sampleEvent().JSONL()), &e); err != nil {
		t.Fatalf("JSONL not valid JSON: %v", err)
	}
	if e.Name != "Log4Shell JNDI" {
		t.Errorf("round-trip wrong: %+v", e)
	}
}

func TestCEF(t *testing.T) {
	cef := sampleEvent().CEF()
	if !strings.HasPrefix(cef, "CEF:0|Lamprey|lamprey|2.0|ids|Log4Shell JNDI|10|") {
		t.Errorf("CEF header wrong: %s", cef)
	}
	if !strings.Contains(cef, "src=10.0.0.5") || !strings.Contains(cef, "dst=10.0.0.9") {
		t.Errorf("CEF missing src/dst: %s", cef)
	}
}

func TestLEEF(t *testing.T) {
	leef := sampleEvent().LEEF()
	if !strings.HasPrefix(leef, "LEEF:2.0|Lamprey|lamprey|2.0|Log4Shell JNDI|") {
		t.Errorf("LEEF header wrong: %s", leef)
	}
	if !strings.Contains(leef, "sev=critical") {
		t.Errorf("LEEF missing severity: %s", leef)
	}
}

func TestSyslog(t *testing.T) {
	s := sampleEvent().Syslog("sensor1")
	// facility local0 (16)*8 + critical(2) = 130
	if !strings.HasPrefix(s, "<130>1 ") {
		t.Errorf("syslog PRI wrong: %s", s)
	}
	if !strings.Contains(s, "sensor1") {
		t.Errorf("syslog missing hostname: %s", s)
	}
}

func TestWriterSink(t *testing.T) {
	var buf bytes.Buffer
	sink := &WriterSink{W: &buf, Format: "cef"}
	if err := EmitAll(sink, []Event{sampleEvent(), sampleEvent()}); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(buf.String(), "\n"); lines != 2 {
		t.Errorf("expected 2 lines, got %d", lines)
	}
}

func TestWebhookSink(t *testing.T) {
	var got Event
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink := NewWebhookSink(srv.URL)
	if err := sink.Emit(sampleEvent()); err != nil {
		t.Fatal(err)
	}
	if got.Name != "Log4Shell JNDI" {
		t.Errorf("webhook did not receive event: %+v", got)
	}
}

func TestWebhookSinkError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	if err := NewWebhookSink(srv.URL).Emit(sampleEvent()); err == nil {
		t.Error("expected error on 500 response")
	}
}
