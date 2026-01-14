package packet

import "github.com/didntpot/hyserver-go/hytale/protocol"

// Status ...
type Status struct {
	Name        protocol.Optional[string]
	MOTD        protocol.Optional[string]
	PlayerCount int32
	MaxPlayers  int32

	NopPacket
}

// ID ...
func (*Status) ID() uint32 { return IDStatus }

// Marshal ...
func (pk *Status) Marshal(r protocol.IO) {
	v := protocol.NewVars(&pk.Offsets, &pk.NullBits, 2, 17)
	v.OptString(0, 0x01, &pk.Name)
	v.OptString(1, 0x02, &pk.MOTD)

	r.NullBits(&pk.NullBits)
	r.Int32LE(&pk.PlayerCount)
	r.Int32LE(&pk.MaxPlayers)
	r.Offsets(&pk.Offsets)

	v.Marshal(r)
}
