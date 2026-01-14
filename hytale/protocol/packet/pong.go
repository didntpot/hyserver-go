package packet

import "github.com/didntpot/hyserver-go/hytale/protocol"

const (
	PongTypeRaw uint8 = iota
	PongTypeDirect
	PongTypeTick
)

// Pong ...
type Pong struct {
	PongID          int32
	TimeSeconds     int32
	TimeNanos       int64
	Type            uint8
	PacketQueueSize int16

	NopPacket
}

// ID ...
func (*Pong) ID() uint32 { return IDPong }

// Marshal ...
func (pk *Pong) Marshal(r protocol.IO) {
	_ = protocol.NewVars(&pk.Offsets, &pk.NullBits, 0, 20)

	r.NullBits(&pk.NullBits)
	r.Int32LE(&pk.PongID)
	r.Int32LE(&pk.TimeSeconds)
	r.Int64(&pk.TimeNanos)
	r.Uint8(&pk.Type)
	r.Int16LE(&pk.PacketQueueSize)
	r.Offsets(&pk.Offsets)
}
