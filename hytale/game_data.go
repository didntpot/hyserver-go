package hytale

import "github.com/google/uuid"

// GameData ...
type GameData struct {
	UUID          uuid.UUID
	Username      string
	IdentityToken string
	ClientType    uint8
}
