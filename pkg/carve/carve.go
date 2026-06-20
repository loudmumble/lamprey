// Package carve extracts transferred files (artifacts) from reassembled HTTP
// response streams. It is a defensive DFIR aid and is OFF by default in the CLI:
// it writes attacker-controlled bytes to disk, so callers must opt in and the
// writer enforces size caps and path sanitization.
package carve

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultMaxFileSize caps a single carved artifact.
const DefaultMaxFileSize = 16 << 20 // 16 MiB

// File is a carved artifact.
type File struct {
	ContentType string
	Data        []byte
	Source      string // request path if seen, else ""
}

// CarveHTTP extracts response bodies (Content-Length framed) from a reassembled
// server->client stream. Chunked transfer encoding is not decoded (documented
// limitation) and such responses are skipped.
func CarveHTTP(stream []byte, maxSize int) []File {
	if maxSize <= 0 {
		maxSize = DefaultMaxFileSize
	}
	var out []File
	data := stream
	for {
		idx := bytes.Index(data, []byte("HTTP/1."))
		if idx < 0 {
			break
		}
		data = data[idx:]
		hdrEnd := bytes.Index(data, []byte("\r\n\r\n"))
		if hdrEnd < 0 {
			break
		}
		header := string(data[:hdrEnd])
		bodyStart := hdrEnd + 4

		ctype := headerValue(header, "Content-Type")
		clen := headerValue(header, "Content-Length")
		if strings.EqualFold(headerValue(header, "Transfer-Encoding"), "chunked") || clen == "" {
			// Skip undecodable / unframed body; continue past this header.
			data = data[bodyStart:]
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(clen))
		if err != nil || n < 0 {
			data = data[bodyStart:]
			continue
		}
		if n > maxSize {
			n = maxSize
		}
		if bodyStart+n > len(data) {
			n = len(data) - bodyStart // truncated capture; carve what we have
		}
		if n > 0 {
			body := make([]byte, n)
			copy(body, data[bodyStart:bodyStart+n])
			out = append(out, File{ContentType: ctype, Data: body})
		}
		data = data[bodyStart+n:]
	}
	return out
}

func headerValue(header, key string) string {
	for _, line := range strings.Split(header, "\r\n") {
		if i := strings.Index(line, ":"); i > 0 {
			if strings.EqualFold(strings.TrimSpace(line[:i]), key) {
				return strings.TrimSpace(line[i+1:])
			}
		}
	}
	return ""
}

// extByContentType maps common content types to file extensions.
func extByContentType(ct string) string {
	ct = strings.ToLower(strings.SplitN(ct, ";", 2)[0])
	switch ct {
	case "text/html":
		return ".html"
	case "application/json":
		return ".json"
	case "image/png":
		return ".png"
	case "image/jpeg":
		return ".jpg"
	case "image/gif":
		return ".gif"
	case "application/pdf":
		return ".pdf"
	case "application/zip":
		return ".zip"
	case "application/octet-stream":
		return ".bin"
	default:
		return ".dat"
	}
}

// WriteFiles writes carved files into dir with sanitized, index-prefixed names.
// dir is created if needed. Returns the paths written.
func WriteFiles(dir string, files []File) ([]string, error) {
	if len(files) == 0 {
		return nil, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	var paths []string
	for i, f := range files {
		name := fmt.Sprintf("artifact_%03d%s", i, extByContentType(f.ContentType))
		// Sanitize: base name only, no traversal.
		name = filepath.Base(filepath.Clean(name))
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, f.Data, 0o644); err != nil {
			return paths, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}
