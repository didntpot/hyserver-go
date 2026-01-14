package packet

import "github.com/didntpot/hyserver-go/hytale/protocol"

const (
	DisconnectTypeNormal uint8 = iota
	DisconnectTypeCrash
	DisconnectTypeKick
	DisconnectTypeBan
)

// Disconnect ...
type Disconnect struct {
	Reason protocol.Optional[string]
	Type   uint8

	NopPacket
}

// ID ...
func (*Disconnect) ID() uint32 { return IDDisconnect }

// Marshal ...
func (pk *Disconnect) Marshal(r protocol.IO) {
	v := protocol.NewVars(&pk.Offsets, &pk.NullBits, 1, 2)
	v.OptString(0, 0x01, &pk.Reason)

	r.NullBits(&pk.NullBits)
	r.Uint8(&pk.Type)
	r.Offsets(&pk.Offsets)

	v.Marshal(r)
}
