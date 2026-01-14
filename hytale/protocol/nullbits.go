package protocol

type NullBits uint8

func (n NullBits) Has(bit uint8) bool {
	return n&NullBits(bit) != 0
}

func (n *NullBits) Set(bit uint8) {
	*n |= NullBits(bit)
}

func (n *NullBits) SetIf(bit uint8, cond bool) {
	if cond {
		*n |= NullBits(bit)
	}
}
