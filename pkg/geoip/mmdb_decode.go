package geoip

import (
	"errors"
	"fmt"
)

// decoder reads the MaxMind DB data-section encoding. base is the offset that
// pointers are resolved relative to (metadata section start, or data section
// start, depending on what is being decoded).
type decoder struct {
	data   []byte
	offset uint32
	base   uint32
}

// decodeAt decodes the value at an absolute offset.
func (d *decoder) decodeAt(offset uint32) (interface{}, error) {
	d.offset = offset
	return d.decode()
}

func (d *decoder) u(n uint32) (uint64, error) {
	if d.offset+n > uint32(len(d.data)) {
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
	if d.offset >= uint32(len(d.data)) {
		return nil, errors.New("geoip: offset past end")
	}
	ctrl := d.data[d.offset]
	d.offset++
	typ := ctrl >> 5

	if typ == 0 { // extended type: real type is next byte + 7
		if d.offset >= uint32(len(d.data)) {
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
		if d.offset+size > uint32(len(d.data)) {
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
		m := make(map[string]interface{}, size)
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
		arr := make([]interface{}, 0, size)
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
		if d.offset+size > uint32(len(d.data)) {
			return nil, fmt.Errorf("geoip: type %d past end", typ)
		}
		d.offset += size
		return nil, nil
	}
}

func (d *decoder) decodePointer(ctrl byte) (interface{}, error) {
	psize := (ctrl >> 3) & 0x3
	var ptr uint32
	switch psize {
	case 0:
		n, err := d.u(1)
		if err != nil {
			return nil, err
		}
		ptr = uint32(ctrl&0x7)<<8 | uint32(n)
	case 1:
		n, err := d.u(2)
		if err != nil {
			return nil, err
		}
		ptr = uint32(ctrl&0x7)<<16 | uint32(n) + 2048
	case 2:
		n, err := d.u(3)
		if err != nil {
			return nil, err
		}
		ptr = uint32(ctrl&0x7)<<24 | uint32(n) + 526336
	case 3:
		n, err := d.u(4)
		if err != nil {
			return nil, err
		}
		ptr = uint32(n)
	}
	// Resolve relative to the section base, then restore the post-pointer offset.
	saved := d.offset
	val, err := d.decodeAt(d.base + ptr)
	d.offset = saved
	return val, err
}
