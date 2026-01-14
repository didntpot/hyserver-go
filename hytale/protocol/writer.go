package protocol

import (
	"bytes"
	"encoding/binary"

	"github.com/google/uuid"
)

// Writer ...
type Writer struct {
	buf *bytes.Buffer
}

// NewWriter ...
func NewWriter() *Writer {
	return &Writer{buf: new(bytes.Buffer)}
}

// Data ...
func (w *Writer) Data() []byte { return w.buf.Bytes() }

// Uint8 ...
func (w *Writer) Uint8(x *uint8) { w.buf.WriteByte(*x) }

// Int16LE ...
func (w *Writer) Int16LE(x *int16) {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], uint16(*x))
	w.buf.Write(b[:])
}

// Int32LE ...
func (w *Writer) Int32LE(x *int32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(*x))
	w.buf.Write(b[:])
}

// Int64 ...
func (w *Writer) Int64(x *int64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(*x))
	w.buf.Write(b[:])
}

// FixedASCII ...
func (w *Writer) FixedASCII(x *string, length int) {
	data := []byte(*x)
	if len(data) > length {
		data = data[:length]
	}
	w.buf.Write(data)
	for i := len(data); i < length; i++ {
		w.buf.WriteByte(0)
	}
}

// VarString ...
func (w *Writer) VarString(x *string) {
	data := []byte(*x)
	w.writeVarInt(uint32(len(data)))
	w.buf.Write(data)
}

// VarASCII ...
func (w *Writer) VarASCII(x *string) { w.VarString(x) }

// ByteSlice ...
func (w *Writer) ByteSlice(x *[]byte) {
	w.writeVarInt(uint32(len(*x)))
	w.buf.Write(*x)
}

// UUID ...
func (w *Writer) UUID(x *uuid.UUID) {
	w.buf.Write((*x)[:])
}

// NullBits ...
func (w *Writer) NullBits(n *NullBits) {
	w.Uint8((*uint8)(n))
}

// Offsets ...
func (w *Writer) Offsets(t *OffsetTable) {
	t.WriteTo(w)
}

// writeVarInt ...
func (w *Writer) writeVarInt(value uint32) {
	for value >= 0x80 {
		w.buf.WriteByte(byte(value&0x7f) | 0x80)
		value >>= 7
	}
	w.buf.WriteByte(byte(value))
}
