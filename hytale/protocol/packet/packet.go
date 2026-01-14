package packet

import "github.com/didntpot/hyserver-go/hytale/protocol"

// Packet ...
type Packet interface {
	ID() uint32
	Marshal(io protocol.IO)
	Compressed() bool
}

// NopPacket ...
type NopPacket struct {
	NullBits protocol.NullBits
	Offsets  protocol.OffsetTable
}

// Compressed ...
func (NopPacket) Compressed() bool { return false }
