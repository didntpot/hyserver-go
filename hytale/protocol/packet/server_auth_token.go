package packet

import "github.com/didntpot/hyserver-go/hytale/protocol"

// ServerAuthToken ...
type ServerAuthToken struct {
	ServerAccessToken protocol.Optional[string]
	PasswordChallenge protocol.Optional[[]byte]

	NopPacket
}

// ID ...
func (*ServerAuthToken) ID() uint32 { return IDServerAuthToken }

// Marshal ...
func (pk *ServerAuthToken) Marshal(r protocol.IO) {
	v := protocol.NewVars(&pk.Offsets, &pk.NullBits, 2, 9)
	v.OptString(0, 0x01, &pk.ServerAccessToken)
	v.OptBytes(1, 0x02, &pk.PasswordChallenge)

	r.NullBits(&pk.NullBits)
	r.Offsets(&pk.Offsets)

	v.Marshal(r)
}
