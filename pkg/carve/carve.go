// Package carve extracts transferred files (artifacts) from reassembled HTTP
// response streams. It is a defensive DFIR aid and is OFF by default in the CLI:
// it writes attacker-controlled bytes to disk, so callers must opt in and the
// writer enforces size caps and path sanitization.
package carve

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/loudmumble/lamprey/pkg/httpx"
)

// DefaultMaxFileSize caps a single carved artifact.
const DefaultMaxFileSize = 16 << 20 // 16 MiB

// File is a carved artifact.
type File struct {
	ContentType string
	Data        []byte
	Source      string // request path if seen, else ""
}

// CarveHTTP extracts response bodies from a reassembled server->client stream.
// It uses the HTTP parser, so chunked transfer-encoding and gzip/deflate
// content-encoding are decoded before the artifact is emitted.
func CarveHTTP(stream []byte, maxSize int) []File {
	if maxSize <= 0 {
		maxSize = DefaultMaxFileSize
	}
	var out []File
	for _, m := range httpx.Parse(stream) {
		if m.IsRequest || len(m.Body) == 0 {
			continue
		}
		body := m.Body
		if len(body) > maxSize {
			body = body[:maxSize]
		}
		data := make([]byte, len(body))
		copy(data, body)
		out = append(out, File{ContentType: m.Header("content-type"), Data: data})
	}
	return out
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
