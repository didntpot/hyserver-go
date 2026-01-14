package protocol

import (
	"encoding/binary"
	"fmt"

	"github.com/google/uuid"
)

// Reader ...
type Reader struct {
	buf []byte
	off int
}

// NewReader ...
func NewReader(buf []byte) *Reader {
	return &Reader{buf: buf, off: 0}
}

// Offset ...
func (r *Reader) Offset() int { return r.off }

// Remaining ...
func (r *Reader) Remaining() int { return len(r.buf) - r.off }

// At ...
func (r *Reader) At(offset int) *Reader { return &Reader{buf: r.buf, off: offset} }

// Uint8 ...
func (r *Reader) Uint8(x *uint8) {
	if r.off >= len(r.buf) {
		r.panicf("read uint8: overflow")
	}
	*x = r.buf[r.off]
	r.off++
}

// Int16LE ...
func (r *Reader) Int16LE(x *int16) {
	if r.off+2 > len(r.buf) {
		r.panicf("read int16le: overflow")
	}
	*x = int16(binary.LittleEndian.Uint16(r.buf[r.off:]))
	r.off += 2
}

// Int32LE ...
func (r *Reader) Int32LE(x *int32) {
	if r.off+4 > len(r.buf) {
		r.panicf("read int32le: overflow")
	}
	*x = int32(binary.LittleEndian.Uint32(r.buf[r.off:]))
	r.off += 4
}

// Int64 ...
func (r *Reader) Int64(x *int64) {
	if r.off+8 > len(r.buf) {
		r.panicf("read int64: overflow")
	}
	*x = int64(binary.BigEndian.Uint64(r.buf[r.off:]))
	r.off += 8
}

// FixedASCII ...
func (r *Reader) FixedASCII(x *string, length int) {
	if r.off+length > len(r.buf) {
		r.panicf("read fixed ascii: overflow")
	}
	data := r.buf[r.off : r.off+length]
	r.off += length
	end := 0
	for end < len(data) && data[end] != 0 {
		end++
	}
	*x = string(data[:end])
}

// VarString ...
func (r *Reader) VarString(x *string) {
	length := r.readVarInt()
	if r.off+int(length) > len(r.buf) {
		r.panicf("read string: overflow len=%d", length)
	}
	*x = string(r.buf[r.off : r.off+int(length)])
	r.off += int(length)
}

// VarASCII ...
func (r *Reader) VarASCII(x *string) { r.VarString(x) }

// ByteSlice ...
func (r *Reader) ByteSlice(x *[]byte) {
	length := r.readVarInt()
	if r.off+int(length) > len(r.buf) {
		r.panicf("read bytes: overflow len=%d", length)
	}
	*x = make([]byte, length)
	copy(*x, r.buf[r.off:r.off+int(length)])
	r.off += int(length)
}

// UUID ...
func (r *Reader) UUID(x *uuid.UUID) {
	if r.off+16 > len(r.buf) {
		r.panicf("read uuid: overflow")
	}
	copy((*x)[:], r.buf[r.off:r.off+16])
	r.off += 16
}

// NullBits ...
func (r *Reader) NullBits(n *NullBits) {
	r.Uint8((*uint8)(n))
}

// Offsets ...
func (r *Reader) Offsets(t *OffsetTable) {
	t.ReadFrom(r)
}

// readVarInt ...
func (r *Reader) readVarInt() uint32 {
	var value uint32
	for shift := 0; shift < 35; shift += 7 {
		if r.off >= len(r.buf) {
			r.panicf("varint: overflow")
		}
		b := r.buf[r.off]
		r.off++
		value |= uint32(b&0x7f) << shift
		if b&0x80 == 0 {
			return value
		}
	}
	r.panicf("varint: too long")
	return 0
}

// panicf ...
func (r *Reader) panicf(format string, args ...any) {
	panic(fmt.Errorf("protocol: "+format, args...))
}
