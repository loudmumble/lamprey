package tlsdecrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
)

// TLS 1.3 cipher suites we support (AES-GCM via stdlib).
const (
	TLS_AES_128_GCM_SHA256 = 0x1301
	TLS_AES_256_GCM_SHA384 = 0x1302
)

// expandLabel implements TLS 1.3 HKDF-Expand-Label (RFC 8446 §7.1).
func expandLabel(newHash func() hash.Hash, secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	var info []byte
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0) // empty context
	return hkdf.Expand(newHash, secret, string(info), length)
}

// trafficKeys derives the AEAD key and IV from a TLS 1.3 traffic secret.
func trafficKeys(suite int, secret []byte) (cipher.AEAD, []byte, error) {
	var newHash func() hash.Hash
	var keyLen int
	switch suite {
	case TLS_AES_128_GCM_SHA256:
		newHash, keyLen = func() hash.Hash { return sha256.New() }, 16
	case TLS_AES_256_GCM_SHA384:
		newHash, keyLen = func() hash.Hash { return sha512.New384() }, 32
	default:
		return nil, nil, fmt.Errorf("tlsdecrypt: unsupported TLS 1.3 suite %#x", suite)
	}
	key, err := expandLabel(newHash, secret, "key", keyLen)
	if err != nil {
		return nil, nil, err
	}
	iv, err := expandLabel(newHash, secret, "iv", 12)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	return aead, iv, nil
}

// Stream13 decrypts one direction of a TLS 1.3 connection. Records must be fed
// in order; the sequence number advances per record.
type Stream13 struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

// NewStream13 builds a decryptor from a traffic secret (e.g. *_TRAFFIC_SECRET_0).
func NewStream13(suite int, trafficSecret []byte) (*Stream13, error) {
	aead, iv, err := trafficKeys(suite, trafficSecret)
	if err != nil {
		return nil, err
	}
	return &Stream13{aead: aead, iv: iv}, nil
}

// nonce computes the per-record nonce: iv XOR seq (right-aligned).
func (s *Stream13) nonce() []byte {
	n := make([]byte, len(s.iv))
	copy(n, s.iv)
	var seqb [8]byte
	binary.BigEndian.PutUint64(seqb[:], s.seq)
	for i := 0; i < 8; i++ {
		n[len(n)-8+i] ^= seqb[i]
	}
	return n
}

// Decrypt decrypts one TLS 1.3 record. recordHeader is the 5-byte record header
// (type 0x17, version, length); ciphertext is the encrypted payload incl. tag.
// It returns the inner plaintext and the true inner content type.
func (s *Stream13) Decrypt(recordHeader, ciphertext []byte) (plaintext []byte, contentType byte, err error) {
	pt, err := s.aead.Open(nil, s.nonce(), ciphertext, recordHeader)
	if err != nil {
		return nil, 0, fmt.Errorf("tlsdecrypt: AEAD open failed (seq %d): %w", s.seq, err)
	}
	s.seq++
	// Strip trailing zero padding; the last non-zero byte is the content type.
	i := len(pt) - 1
	for i >= 0 && pt[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, 0, fmt.Errorf("tlsdecrypt: empty inner plaintext")
	}
	return pt[:i], pt[i], nil
}
