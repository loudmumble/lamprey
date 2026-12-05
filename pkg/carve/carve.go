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
const (
	DefaultMaxFileSize   = 16 << 20  // 16 MiB
	DefaultMaxTotalFiles = 1000
	DefaultMaxTotalBytes = 256 << 20 // 256 MiB
)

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
// Uses os.OpenRoot to prevent symlink traversal/overwrite attacks and restricts
// permissions to 0700/0600 with total file and byte caps.
func WriteFiles(dir string, files []File) ([]string, error) {
	if len(files) == 0 {
		return nil, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	var paths []string
	var totalBytes int64
	for i, f := range files {
		if i >= DefaultMaxTotalFiles {
			break
		}
		if totalBytes+int64(len(f.Data)) > DefaultMaxTotalBytes {
			break
		}
		name := fmt.Sprintf("artifact_%03d%s", i, extByContentType(f.ContentType))
		// Sanitize: base name only, no traversal.
		name = filepath.Base(filepath.Clean(name))
		wf, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			return paths, err
		}
		if _, err := wf.Write(f.Data); err != nil {
			_ = wf.Close()
			return paths, err
		}
		if err := wf.Close(); err != nil {
			return paths, err
		}
		totalBytes += int64(len(f.Data))
		paths = append(paths, filepath.Join(dir, name))
	}
	return paths, nil
}
