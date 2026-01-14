package packet

import "github.com/didntpot/hyserver-go/hytale/protocol"

// AuthToken ...
type AuthToken struct {
	AccessToken              protocol.Optional[string]
	ServerAuthorizationGrant protocol.Optional[string]

	NopPacket
}

// ID ...
func (*AuthToken) ID() uint32 { return IDAuthToken }

// Marshal ...
func (pk *AuthToken) Marshal(r protocol.IO) {
	v := protocol.NewVars(&pk.Offsets, &pk.NullBits, 2, 9)
	v.OptString(0, 0x01, &pk.AccessToken)
	v.OptString(1, 0x02, &pk.ServerAuthorizationGrant)

	r.NullBits(&pk.NullBits)
	r.Offsets(&pk.Offsets)

	v.Marshal(r)
}
