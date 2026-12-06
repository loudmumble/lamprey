package httpx

import (
	"bytes"
	"compress/zlib"
	"testing"
)

func TestChunkedNegativeAndOverflowNoPanic(t *testing.T) {
	cases := []string{
		"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\nabc\r\n0\r\n\r\n",
		"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n7fffffffffffffff\r\nabc\r\n",
		"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1000000\r\nshort",
		"POST / HTTP/1.1\r\nContent-Length: 16777216\r\n\r\ntiny",
	}
	for _, raw := range cases {
		msgs := Parse([]byte(raw))
		if len(msgs) == 0 {
			t.Fatalf("expected parsed message for %q", raw)
		}
		if len(msgs[0].Body) > 16 {
			t.Errorf("unexpected large/zero-filled body len=%d for %q", len(msgs[0].Body), raw)
		}
	}
}

func TestHTTPDeflateZlibAndInvalidEncoding(t *testing.T) {
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	zw.Write([]byte("secret_payload_zlib"))
	zw.Close()

	raw := "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: " +
		string([]byte{byte('0' + zbuf.Len()/10), byte('0' + zbuf.Len()%10)}) + "\r\n\r\n"
	if zbuf.Len() < 10 {
		t.Fatal("unexpected tiny zlib payload")
	}
	msgBytes := append([]byte(raw), zbuf.Bytes()...)
	msgs := Parse(msgBytes)
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if string(msgs[0].Body) != "secret_payload_zlib" || !msgs[0].Decoded {
		t.Errorf("expected zlib deflate decode, got body=%q decoded=%v", string(msgs[0].Body), msgs[0].Decoded)
	}

	// Corrupt gzip body must NOT claim Decoded=true
	bad := "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\n\r\nhello"
	msgs2 := Parse([]byte(bad))
	if len(msgs2) != 1 || msgs2[0].Decoded {
		t.Errorf("corrupt gzip should have Decoded=false, got %+v", msgs2)
	}
}
