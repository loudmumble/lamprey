package tlsdecrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
)

// TLS 1.2 AEAD cipher suites we support.
const (
	TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256   = 0xc02f
	TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xc02b
	TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384   = 0xc030
	TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xc02c
	TLS_RSA_WITH_AES_128_GCM_SHA256         = 0x009c
	TLS_RSA_WITH_AES_256_GCM_SHA384         = 0x009d
)

func suite12Params(suite int) (newHash func() hash.Hash, keyLen int, ok bool) {
	switch suite {
	case TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_128_GCM_SHA256:
		return func() hash.Hash { return sha256.New() }, 16, true
	case TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_256_GCM_SHA384:
		return func() hash.Hash { return sha512.New384() }, 32, true
	}
	return nil, 0, false
}

// pHash is the TLS 1.2 P_hash construction (RFC 5246 §5).
func pHash(newHash func() hash.Hash, secret, seed []byte, length int) []byte {
	hmacSum := func(data []byte) []byte {
		m := hmac.New(newHash, secret)
		m.Write(data)
		return m.Sum(nil)
	}
	var out []byte
	a := hmacSum(seed) // A(1)
	for len(out) < length {
		out = append(out, hmacSum(append(append([]byte{}, a...), seed...))...)
		a = hmacSum(a)
	}
	return out[:length]
}

func prf12(newHash func() hash.Hash, secret []byte, label string, seed []byte, length int) []byte {
	return pHash(newHash, secret, append([]byte(label), seed...), length)
}

// Stream12 decrypts one direction of a TLS 1.2 AEAD (AES-GCM) connection. The
// caller supplies the record sequence number (which counts all records since the
// cipher was activated by ChangeCipherSpec).
type Stream12 struct {
	aead    cipher.AEAD
	fixedIV []byte // 4-byte implicit nonce prefix
}

// newStream12 derives keys from the master secret and randoms for the given
// direction. server selects the server write keys, else the client write keys.
func newStream12(suite int, masterSecret, clientRandom, serverRandom []byte, server bool) (*Stream12, error) {
	newHash, keyLen, ok := suite12Params(suite)
	if !ok {
		return nil, fmt.Errorf("tlsdecrypt: unsupported TLS 1.2 suite %#x", suite)
	}
	const fixedIVLen = 4
	need := 2*keyLen + 2*fixedIVLen
	seed := append(append([]byte{}, serverRandom...), clientRandom...)
	kb := prf12(newHash, masterSecret, "key expansion", seed, need)

	off := 0 // AEAD has zero-length MAC keys
	clientKey := kb[off : off+keyLen]
	off += keyLen
	serverKey := kb[off : off+keyLen]
	off += keyLen
	clientIV := kb[off : off+fixedIVLen]
	off += fixedIVLen
	serverIV := kb[off : off+fixedIVLen]

	key, iv := clientKey, clientIV
	if server {
		key, iv = serverKey, serverIV
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Stream12{aead: aead, fixedIV: append([]byte{}, iv...)}, nil
}

// Decrypt decrypts a TLS 1.2 GCM record. recordHeader is the 5-byte header;
// record is the fragment (8-byte explicit nonce || ciphertext || 16-byte tag).
func (s *Stream12) Decrypt(seq uint64, recordHeader, record []byte) ([]byte, error) {
	if len(recordHeader) < 3 {
		return nil, fmt.Errorf("tlsdecrypt: TLS 1.2 record header too short")
	}
	if len(record) < 8+16 {
		return nil, fmt.Errorf("tlsdecrypt: TLS 1.2 record too short")
	}
	explicit := record[:8]
	ct := record[8:]
	nonce := append(append([]byte{}, s.fixedIV...), explicit...)

	plen := len(ct) - 16
	if plen < 0 || plen > 65535 {
		return nil, fmt.Errorf("tlsdecrypt: invalid TLS 1.2 plaintext length %d", plen)
	}
	var aad []byte
	aad = binary.BigEndian.AppendUint64(aad, seq)
	aad = append(aad, recordHeader[0])      // content type
	aad = append(aad, recordHeader[1:3]...) // version
	aad = binary.BigEndian.AppendUint16(aad, uint16(plen))

	pt, err := s.aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("tlsdecrypt: TLS 1.2 AEAD open failed (seq %d): %w", seq, err)
	}
	return pt, nil
}
