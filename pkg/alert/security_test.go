package alert

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAlertLogInjectionNeutralized(t *testing.T) {
	ev := Event{
		Category: "ids\nforged",
		Severity: "high\r\n",
		Name:     "bad|name\twith\nlines",
		Message:  "msg\r\nforged|line\tkey=val",
		Src:      "10.0.0.1\n",
		Fields:   map[string]string{"bad key": "val\r\ninject\tfoo=bar"},
	}
	for name, out := range map[string]string{
		"CEF":    ev.CEF(),
		"LEEF":   ev.LEEF(),
		"Syslog": ev.Syslog("host name\n"),
	} {
		if strings.ContainsAny(out, "\r\n") {
			t.Errorf("%s output contains raw CR/LF: %q", name, out)
		}
	}
}

func TestWebhookSSRFAndRedirectBlocked(t *testing.T) {
	// Non-HTTP scheme rejected
	if err := NewWebhookSink("file:///etc/passwd").Emit(sampleEvent()); err == nil {
		t.Error("expected error for file:// webhook URL")
	}

	// Cloud metadata IP rejected
	if err := NewWebhookSink("http://169.254.169.254/latest/meta-data/").Emit(sampleEvent()); err == nil {
		t.Error("expected error for AWS metadata webhook URL")
	}

	// Redirects rejected
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
	}))
	defer srv.Close()
	if err := NewWebhookSink(srv.URL).Emit(sampleEvent()); err == nil {
		t.Error("expected error when webhook attempts redirect")
	}
}
