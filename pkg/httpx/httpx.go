// Package httpx parses HTTP/1.x request and response messages from reassembled
// TCP stream bytes. It decodes chunked transfer-encoding and gzip/deflate
// content-encoding so that downstream credential and IDS scanning sees the real
// (decompressed, de-chunked) body — closing a major detection blind spot. Pure
// stdlib.
package httpx

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strconv"
	"strings"
)

// MaxBodyBytes caps a decoded body to bound memory.
const MaxBodyBytes = 16 << 20

// Message is a parsed HTTP request or response.
type Message struct {
	IsRequest bool
	// Request fields
	Method string
	URI    string
	// Response fields
	Status int
	// Common
	Version string
	Headers map[string]string
	Body    []byte
	// Decoded is true when the body was de-chunked and/or decompressed (i.e.
	// differs from the raw wire bytes), so scanning it gains coverage a raw
	// stream scan would miss.
	Decoded bool
}

// Header returns a header value (case-insensitive), or "".
func (m *Message) Header(key string) string { return m.Headers[strings.ToLower(key)] }

// Summary returns a structured summary for reporting.
func (m *Message) Summary(srcIP, dstIP string) map[string]interface{} {
	out := map[string]interface{}{"src_ip": srcIP, "dst_ip": dstIP, "host": m.Header("host")}
	if m.IsRequest {
		out["kind"] = "request"
		out["method"] = m.Method
		out["uri"] = m.URI
		out["user_agent"] = m.Header("user-agent")
	} else {
		out["kind"] = "response"
		out["status"] = m.Status
		out["server"] = m.Header("server")
		out["content_type"] = m.Header("content-type")
	}
	return out
}

var (
	reqLineRe = []string{"GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "CONNECT ", "TRACE "}
)

func looksLikeRequest(line string) bool {
	for _, m := range reqLineRe {
		if strings.HasPrefix(line, m) {
			return true
		}
	}
	return false
}

// Parse decodes all HTTP messages found sequentially in a reassembled stream
// (handles keep-alive pipelines). Malformed tails are skipped.
func Parse(stream []byte) []*Message {
	var msgs []*Message
	r := bufio.NewReader(bytes.NewReader(stream))
	for {
		msg, ok := parseOne(r)
		if !ok {
			break
		}
		if msg != nil {
			msgs = append(msgs, msg)
		}
	}
	return msgs
}

func parseOne(r *bufio.Reader) (*Message, bool) {
	startLine, err := readLine(r)
	if err != nil {
		return nil, false
	}
	if startLine == "" {
		return nil, true // blank between messages; keep going
	}
	m := &Message{Headers: map[string]string{}}
	switch {
	case strings.HasPrefix(startLine, "HTTP/"):
		parts := strings.SplitN(startLine, " ", 3)
		if len(parts) < 2 {
			return nil, false
		}
		m.Version = parts[0]
		m.Status, _ = strconv.Atoi(parts[1])
	case looksLikeRequest(startLine):
		parts := strings.SplitN(startLine, " ", 3)
		if len(parts) < 3 {
			return nil, false
		}
		m.IsRequest = true
		m.Method, m.URI, m.Version = parts[0], parts[1], parts[2]
	default:
		return nil, false // not an HTTP message boundary
	}

	// Headers
	for {
		line, err := readLine(r)
		if err != nil {
			return m, false
		}
		if line == "" {
			break
		}
		if i := strings.Index(line, ":"); i > 0 {
			k := strings.ToLower(strings.TrimSpace(line[:i]))
			m.Headers[k] = strings.TrimSpace(line[i+1:])
		}
	}

	// Body
	chunked := strings.EqualFold(m.Header("transfer-encoding"), "chunked")
	body, ok := readBody(r, m)
	if !ok {
		return m, false
	}
	enc := strings.ToLower(strings.TrimSpace(m.Header("content-encoding")))
	decoded, decompressed := decodeContentEncoding(enc, body)
	m.Body = decoded
	m.Decoded = chunked || decompressed
	return m, true
}

func readBody(r *bufio.Reader, m *Message) ([]byte, bool) {
	if strings.EqualFold(m.Header("transfer-encoding"), "chunked") {
		return readChunked(r)
	}
	if cl := m.Header("content-length"); cl != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(cl), 10, 64)
		if err != nil || n < 0 {
			return nil, true
		}
		if n > MaxBodyBytes {
			n = MaxBodyBytes
		}
		// Stream-read up to n bytes instead of eagerly pre-allocating n bytes.
		buf, _ := io.ReadAll(io.LimitReader(r, n))
		return buf, true
	}
	// No framing: requests have no body; responses without length read to EOF
	// only when the connection closes — for safety we don't drain here.
	return nil, true
}

func readChunked(r *bufio.Reader) ([]byte, bool) {
	var out bytes.Buffer
	for {
		line, err := readLine(r)
		if err != nil {
			return out.Bytes(), true
		}
		// chunk size may have extensions after ';'
		sizeStr := strings.TrimSpace(line)
		if i := strings.Index(sizeStr, ";"); i >= 0 {
			sizeStr = sizeStr[:i]
		}
		size, err := strconv.ParseInt(strings.TrimSpace(sizeStr), 16, 64)
		if err != nil || size < 0 {
			return out.Bytes(), true
		}
		if size == 0 {
			readLine(r) // trailing CRLF
			break
		}
		remaining := int64(MaxBodyBytes - out.Len())
		if remaining <= 0 {
			break
		}
		if size > remaining {
			size = remaining
		}
		n, copyErr := io.Copy(&out, io.LimitReader(r, size))
		if copyErr != nil || n < size {
			return out.Bytes(), true
		}
		readLine(r) // CRLF after chunk
	}
	return out.Bytes(), true
}

func decodeContentEncoding(enc string, body []byte) ([]byte, bool) {
	if len(body) == 0 {
		return body, false
	}
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "gzip":
		if zr, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
			defer zr.Close()
			if dec, err := io.ReadAll(io.LimitReader(zr, MaxBodyBytes)); err == nil {
				return dec, true
			}
		}
	case "deflate":
		// RFC 9110: HTTP "deflate" uses zlib framing (RFC 1950); fall back to
		// raw deflate (RFC 1951) for non-compliant servers.
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			defer zr.Close()
			if dec, err := io.ReadAll(io.LimitReader(zr, MaxBodyBytes)); err == nil {
				return dec, true
			}
		}
		fr := flate.NewReader(bytes.NewReader(body))
		defer fr.Close()
		if dec, err := io.ReadAll(io.LimitReader(fr, MaxBodyBytes)); err == nil && len(dec) > 0 {
			return dec, true
		}
	}
	return body, false
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
