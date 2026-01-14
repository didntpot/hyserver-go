package packet

import "github.com/didntpot/hyserver-go/hytale/protocol"

// ConnectAccept ...
type ConnectAccept struct {
	PasswordChallenge protocol.Optional[[]byte]

	NopPacket
}

// ID ...
func (*ConnectAccept) ID() uint32 { return IDConnectAccept }

// Marshal ...
func (pk *ConnectAccept) Marshal(r protocol.IO) {
	if pk.PasswordChallenge.Set() {
		pk.NullBits.Set(0x01)
	}
	r.NullBits(&pk.NullBits)
	if pk.NullBits.Has(0x01) {
		b := pk.PasswordChallenge.Get()
		r.ByteSlice(&b)
		pk.PasswordChallenge = protocol.Option(b)
	}
}
