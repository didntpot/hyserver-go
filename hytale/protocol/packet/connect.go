package packet

import (
	"github.com/didntpot/hyserver-go/hytale/protocol"
	"github.com/google/uuid"
)

const (
	ClientTypeGame uint8 = iota
	ClientTypeEditor
)

// Connect ...
type Connect struct {
	ProtocolHash  string
	ClientType    uint8
	Language      protocol.Optional[string]
	IdentityToken protocol.Optional[string]
	UUID          uuid.UUID
	Username      string
	ReferralData  protocol.Optional[[]byte]

	NopPacket
}

// ID ...
func (*Connect) ID() uint32 { return IDConnect }

// Marshal ...
func (pk *Connect) Marshal(r protocol.IO) {
	v := protocol.NewVars(&pk.Offsets, &pk.NullBits, 5, 102)
	v.OptASCII(0, 0x01, &pk.Language)
	v.OptString(1, 0x02, &pk.IdentityToken)
	v.ReqString(2, &pk.Username)
	v.OptBytes(3, 0x04, &pk.ReferralData)
	v.Skip(4)

	r.NullBits(&pk.NullBits)
	r.FixedASCII(&pk.ProtocolHash, 64)
	r.Uint8(&pk.ClientType)
	r.UUID(&pk.UUID)
	r.Offsets(&pk.Offsets)

	v.Marshal(r)
}
