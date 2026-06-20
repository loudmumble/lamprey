package httpx

import (
	"bytes"
	"compress/gzip"
	"testing"
)

func TestParseRequest(t *testing.T) {
	stream := []byte("POST /login HTTP/1.1\r\nHost: ex.com\r\nUser-Agent: curl/8\r\nContent-Length: 11\r\n\r\nuser=admin!")
	msgs := Parse(stream)
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	m := msgs[0]
	if !m.IsRequest || m.Method != "POST" || m.URI != "/login" {
		t.Errorf("request line wrong: %+v", m)
	}
	if m.Header("host") != "ex.com" || m.Header("user-agent") != "curl/8" {
		t.Errorf("headers wrong: %v", m.Headers)
	}
	if string(m.Body) != "user=admin!" {
		t.Errorf("body wrong: %q", m.Body)
	}
}

func TestParseChunkedResponse(t *testing.T) {
	stream := []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n")
	msgs := Parse(stream)
	if len(msgs) != 1 || msgs[0].IsRequest {
		t.Fatalf("expected 1 response, got %+v", msgs)
	}
	if string(msgs[0].Body) != "Wikipedia" {
		t.Errorf("de-chunk wrong: %q", msgs[0].Body)
	}
	if msgs[0].Status != 200 {
		t.Errorf("status wrong: %d", msgs[0].Status)
	}
}

func TestParseGzipResponse(t *testing.T) {
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte("secret=topsecretvalue"))
	w.Close()

	body := gz.Bytes()
	hdr := []byte("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: " +
		itoa(len(body)) + "\r\n\r\n")
	stream := append(hdr, body...)

	msgs := Parse(stream)
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if string(msgs[0].Body) != "secret=topsecretvalue" {
		t.Errorf("gzip body not decompressed: %q", msgs[0].Body)
	}
}

func TestPipelinedMessages(t *testing.T) {
	stream := []byte("GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: y\r\n\r\n")
	msgs := Parse(stream)
	if len(msgs) != 2 {
		t.Fatalf("expected 2 pipelined requests, got %d", len(msgs))
	}
	if msgs[0].URI != "/a" || msgs[1].URI != "/b" {
		t.Errorf("pipelined URIs wrong: %q %q", msgs[0].URI, msgs[1].URI)
	}
}

func TestNonHTTP(t *testing.T) {
	if msgs := Parse([]byte("\x16\x03\x01 binary garbage")); len(msgs) != 0 {
		t.Errorf("non-HTTP should yield no messages, got %d", len(msgs))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
