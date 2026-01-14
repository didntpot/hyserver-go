package oauth

import "time"

// Token ...
type Token struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	Expiry       time.Time `json:"expiry,omitempty"`
}

// Valid ...
func (t *Token) Valid() bool {
	return t.AccessToken != "" && !t.Expired()
}

// Expired ...
func (t *Token) Expired() bool {
	if t.Expiry.IsZero() {
		return false
	}
	return time.Now().After(t.Expiry.Add(-10 * time.Second))
}
