package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	sessionServiceURL = "https://sessions.hytale.com"
	accountDataURL    = "https://account-data.hytale.com"
	requestTimeout    = 5 * time.Second
	userAgent         = "hyserver-go/1.0 <https://github.com/didntpot/hyserver-go>"
)

// Client ...
type Client struct {
	http    *http.Client
	baseURL string
}

// NewClient ...
func NewClient() *Client {
	return &Client{
		http:    &http.Client{Timeout: requestTimeout},
		baseURL: sessionServiceURL,
	}
}

// JWKS ...
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWK ...
type JWK struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

// Profile ...
type Profile struct {
	UUID     string `json:"uuid"`
	Username string `json:"username"`
}

// Session ...
type Session struct {
	SessionToken  string `json:"sessionToken"`
	IdentityToken string `json:"identityToken"`
	ExpiresAt     string `json:"expiresAt"`
}

// GetJWKS ...
func (c *Client) GetJWKS() (*JWKS, error) {
	req, err := http.NewRequest("GET", c.baseURL+"/.well-known/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("jwks: %d - %s", resp.StatusCode, body)
	}

	var jwks JWKS
	if err = json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, err
	}
	return &jwks, nil
}

// GetProfiles ...
func (c *Client) GetProfiles(oauthToken string) ([]Profile, error) {
	req, err := http.NewRequest("GET", accountDataURL+"/my-account/get-profiles", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+oauthToken)
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("profiles: %d - %s", resp.StatusCode, body)
	}

	var data struct {
		Profiles []Profile `json:"profiles"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}
	return data.Profiles, nil
}

// CreateSession ...
func (c *Client) CreateSession(oauthToken, profileUUID string) (*Session, error) {
	body, _ := json.Marshal(map[string]string{"uuid": profileUUID})
	req, err := http.NewRequest("POST", c.baseURL+"/game-session/new", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+oauthToken)
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("create session: %d - %s", resp.StatusCode, respBody)
	}

	var session Session
	if err = json.NewDecoder(resp.Body).Decode(&session); err != nil {
		return nil, err
	}
	return &session, nil
}

// RequestAuthGrant ...
func (c *Client) RequestAuthGrant(clientIdentityToken, serverAudience, serverSessionToken string) (string, error) {
	body, _ := json.Marshal(map[string]string{
		"identityToken": clientIdentityToken,
		"aud":           serverAudience,
	})

	req, err := http.NewRequest("POST", c.baseURL+"/server-join/auth-grant", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+serverSessionToken)
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("auth grant: %d - %s", resp.StatusCode, respBody)
	}

	var result struct {
		AuthorizationGrant string `json:"authorizationGrant"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	if result.AuthorizationGrant == "" {
		return "", fmt.Errorf("auth grant: empty response")
	}
	return result.AuthorizationGrant, nil
}

// ExchangeAuthGrant ...
func (c *Client) ExchangeAuthGrant(authGrant, x509Fingerprint, bearerToken string) (string, error) {
	body, _ := json.Marshal(map[string]string{
		"authorizationGrant": authGrant,
		"x509Fingerprint":    x509Fingerprint,
	})
	req, err := http.NewRequest("POST", c.baseURL+"/server-join/auth-token", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("exchange: %d - %s", resp.StatusCode, respBody)
	}

	var result struct {
		AccessToken string `json:"accessToken"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	return result.AccessToken, nil
}

// TerminateSession ...
func (c *Client) TerminateSession(sessionToken string) error {
	req, err := http.NewRequest("DELETE", c.baseURL+"/game-session", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("terminate: %d - %s", resp.StatusCode, respBody)
	}
	return nil
}
