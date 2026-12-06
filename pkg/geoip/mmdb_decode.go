package geoip

import (
	"errors"
	"fmt"
)

const maxDecodeDepth = 64

// decoder reads the MaxMind DB data-section encoding. base is the offset that
// pointers are resolved relative to (metadata section start, or data section
// start, depending on what is being decoded).
type decoder struct {
	data    []byte
	offset  uint32
	base    uint32
	depth   int
	visited map[uint32]bool
}

// decodeAt decodes the value at an absolute offset.
func (d *decoder) decodeAt(offset uint32) (interface{}, error) {
	if uint64(offset) >= uint64(len(d.data)) {
		return nil, errors.New("geoip: offset past end")
	}
	d.offset = offset
	return d.decode()
}

func (d *decoder) remaining() uint64 {
	if uint64(d.offset) >= uint64(len(d.data)) {
		return 0
	}
	return uint64(len(d.data)) - uint64(d.offset)
}

func (d *decoder) u(n uint32) (uint64, error) {
	if uint64(n) > d.remaining() {
		return 0, errors.New("geoip: read past end")
	}
	var v uint64
	for i := uint32(0); i < n; i++ {
		v = v<<8 | uint64(d.data[d.offset+i])
	}
	d.offset += n
	return v, nil
}

func (d *decoder) decode() (interface{}, error) {
	if d.depth >= maxDecodeDepth {
		return nil, errors.New("geoip: max decode depth exceeded")
	}
	if uint64(d.offset) >= uint64(len(d.data)) {
		return nil, errors.New("geoip: offset past end")
	}
	d.depth++
	defer func() { d.depth-- }()

	ctrl := d.data[d.offset]
	d.offset++
	typ := ctrl >> 5

	if typ == 0 { // extended type: real type is next byte + 7
		if uint64(d.offset) >= uint64(len(d.data)) {
			return nil, errors.New("geoip: truncated extended type")
		}
		typ = d.data[d.offset] + 7
		d.offset++
	}

	// Pointers don't use the size-adjustment scheme below.
	if typ == 1 {
		return d.decodePointer(ctrl)
	}

	size := uint32(ctrl & 0x1f)
	switch size {
	case 29:
		n, err := d.u(1)
		if err != nil {
			return nil, err
		}
		size = 29 + uint32(n)
	case 30:
		n, err := d.u(2)
		if err != nil {
			return nil, err
		}
		size = 285 + uint32(n)
	case 31:
		n, err := d.u(3)
		if err != nil {
			return nil, err
		}
		size = 65821 + uint32(n)
	}

	switch typ {
	case 2: // utf8 string
		if uint64(size) > d.remaining() {
			return nil, errors.New("geoip: string past end")
		}
		s := string(d.data[d.offset : d.offset+size])
		d.offset += size
		return s, nil
	case 5, 6, 9, 10: // uint16, uint32, uint64, uint128 (as uint64 best-effort)
		v, err := d.u(size)
		if err != nil {
			return nil, err
		}
		return v, nil
	case 7: // map
		// Each map entry consumes at least 2 bytes (key + value); cap pre-allocation.
		if uint64(size)*2 > d.remaining() {
			return nil, errors.New("geoip: map size exceeds remaining data")
		}
		initCap := int(size)
		if initCap > 1024 {
			initCap = 1024
		}
		m := make(map[string]interface{}, initCap)
		for i := uint32(0); i < size; i++ {
			k, err := d.decode()
			if err != nil {
				return nil, err
			}
			ks, _ := k.(string)
			v, err := d.decode()
			if err != nil {
				return nil, err
			}
			m[ks] = v
		}
		return m, nil
	case 11: // array
		if uint64(size) > d.remaining() {
			return nil, errors.New("geoip: array size exceeds remaining data")
		}
		initCap := int(size)
		if initCap > 1024 {
			initCap = 1024
		}
		arr := make([]interface{}, 0, initCap)
		for i := uint32(0); i < size; i++ {
			v, err := d.decode()
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		return arr, nil
	case 14: // boolean (size is the value)
		return size != 0, nil
	case 8: // int32
		v, err := d.u(size)
		if err != nil {
			return nil, err
		}
		return int(int32(v)), nil
	default:
		// double(3), bytes(4), float(15), and anything else: skip the bytes.
		if uint64(size) > d.remaining() {
			return nil, fmt.Errorf("geoip: type %d past end", typ)
		}
		d.offset += size
		return nil, nil
	}
}

func (d *decoder) decodePointer(ctrl byte) (interface{}, error) {
	psize := (ctrl >> 3) & 0x3
	var ptr uint64
	switch psize {
	case 0:
		n, err := d.u(1)
		if err != nil {
			return nil, err
		}
		ptr = uint64(ctrl&0x7)<<8 | n
	case 1:
		n, err := d.u(2)
		if err != nil {
			return nil, err
		}
		ptr = (uint64(ctrl&0x7)<<16 | n) + 2048
	case 2:
		n, err := d.u(3)
		if err != nil {
			return nil, err
		}
		ptr = (uint64(ctrl&0x7)<<24 | n) + 526336
	case 3:
		n, err := d.u(4)
		if err != nil {
			return nil, err
		}
		ptr = n
	}
	target := uint64(d.base) + ptr
	if target >= uint64(len(d.data)) || target > 0xFFFFFFFF {
		return nil, errors.New("geoip: pointer past end")
	}
	t32 := uint32(target)
	if d.visited == nil {
		d.visited = make(map[uint32]bool)
	}
	if d.visited[t32] {
		return nil, errors.New("geoip: pointer cycle detected")
	}
	d.visited[t32] = true
	defer delete(d.visited, t32)

	// Resolve relative to the section base, then restore the post-pointer offset.
	saved := d.offset
	val, err := d.decodeAt(t32)
	d.offset = saved
	return val, err
}
