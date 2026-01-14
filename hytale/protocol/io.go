package protocol

import "github.com/google/uuid"

// IO ...
type IO interface {
	Uint8(x *uint8)
	Int16LE(x *int16)
	Int32LE(x *int32)
	Int64(x *int64)
	FixedASCII(x *string, length int)
	VarString(x *string)
	VarASCII(x *string)
	ByteSlice(x *[]byte)
	UUID(x *uuid.UUID)

	NullBits(n *NullBits)
	Offsets(t *OffsetTable)
}
