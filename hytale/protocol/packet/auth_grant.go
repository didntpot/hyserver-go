package packet

import "github.com/didntpot/hyserver-go/hytale/protocol"

// AuthGrant ...
type AuthGrant struct {
	AuthorizationGrant  protocol.Optional[string]
	ServerIdentityToken protocol.Optional[string]

	NopPacket
}

// ID ...
func (*AuthGrant) ID() uint32 { return IDAuthGrant }

// Marshal ...
func (pk *AuthGrant) Marshal(r protocol.IO) {
	v := protocol.NewVars(&pk.Offsets, &pk.NullBits, 2, 9)
	v.OptString(0, 0x01, &pk.AuthorizationGrant)
	v.OptString(1, 0x02, &pk.ServerIdentityToken)

	r.NullBits(&pk.NullBits)
	r.Offsets(&pk.Offsets)

	v.Marshal(r)
}
