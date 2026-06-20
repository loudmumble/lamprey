package carve

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCarveHTTPContentLength(t *testing.T) {
	body := "<html>hello</html>"
	stream := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 18\r\n\r\n" + body +
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
	files := CarveHTTP(stream, 0)
	if len(files) != 2 {
		t.Fatalf("expected 2 files, got %d", len(files))
	}
	if string(files[0].Data) != body || files[0].ContentType != "text/html" {
		t.Errorf("first file wrong: %q %q", files[0].Data, files[0].ContentType)
	}
	if string(files[1].Data) != "{}" {
		t.Errorf("second file wrong: %q", files[1].Data)
	}
}

func TestCarveDecodesChunked(t *testing.T) {
	stream := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
	files := CarveHTTP(stream, 0)
	if len(files) != 1 {
		t.Fatalf("expected 1 carved file from chunked body, got %d", len(files))
	}
	if string(files[0].Data) != "hello world" {
		t.Errorf("chunked body not de-chunked: %q", files[0].Data)
	}
}

func TestWriteFiles(t *testing.T) {
	dir := t.TempDir()
	files := []File{
		{ContentType: "image/png", Data: []byte{0x89, 'P', 'N', 'G'}},
		{ContentType: "application/json", Data: []byte("{}")},
	}
	paths, err := WriteFiles(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 2 {
		t.Fatalf("expected 2 paths, got %d", len(paths))
	}
	if filepath.Ext(paths[0]) != ".png" || filepath.Ext(paths[1]) != ".json" {
		t.Errorf("extensions wrong: %v", paths)
	}
	if b, _ := os.ReadFile(paths[1]); string(b) != "{}" {
		t.Errorf("written content wrong: %q", b)
	}
}
