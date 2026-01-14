package packet

import "github.com/didntpot/hyserver-go/hytale/protocol"

// Ping ...
type Ping struct {
	PingID              int32
	TimeSeconds         int32
	TimeNanos           int64
	LastPingValueRaw    int32
	LastPingValueDirect int32
	LastPingValueTick   int32

	NopPacket
}

// ID ...
func (*Ping) ID() uint32 { return IDPing }

// Marshal ...
func (pk *Ping) Marshal(r protocol.IO) {
	_ = protocol.NewVars(&pk.Offsets, &pk.NullBits, 0, 29)

	r.NullBits(&pk.NullBits)
	r.Int32LE(&pk.PingID)
	r.Int32LE(&pk.TimeSeconds)
	r.Int64(&pk.TimeNanos)
	r.Int32LE(&pk.LastPingValueRaw)
	r.Int32LE(&pk.LastPingValueDirect)
	r.Int32LE(&pk.LastPingValueTick)
	r.Offsets(&pk.Offsets)
}
