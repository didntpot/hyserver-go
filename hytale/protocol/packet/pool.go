package packet

// Pool ...
type Pool map[uint32]func() Packet

// NewPool ...
func NewPool() Pool {
	return Pool{
		IDConnect:         func() Packet { return &Connect{} },
		IDDisconnect:      func() Packet { return &Disconnect{} },
		IDConnectAccept:   func() Packet { return &ConnectAccept{} },
		IDAuthGrant:       func() Packet { return &AuthGrant{} },
		IDAuthToken:       func() Packet { return &AuthToken{} },
		IDServerAuthToken: func() Packet { return &ServerAuthToken{} },
		IDPing:            func() Packet { return &Ping{} },
		IDPong:            func() Packet { return &Pong{} },
		IDStatus:          func() Packet { return &Status{} },
	}
}
