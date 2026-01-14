package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

const (
	deviceAuthURL = "https://oauth.accounts.hytale.com/oauth2/device/auth"
	tokenURL      = "https://oauth.accounts.hytale.com/oauth2/token"
	clientID      = "hytale-server"
	scopes        = "openid offline auth:server"
)

// RequestDeviceToken ...
func RequestDeviceToken(ctx context.Context) (*Token, error) {
	deviceAuth, err := requestDeviceAuth()
	if err != nil {
		return nil, fmt.Errorf("request device auth: %w", err)
	}

	displayCode(deviceAuth)

	deadline := time.Now().Add(time.Duration(deviceAuth.ExpiresIn) * time.Second)
	interval := max(deviceAuth.Interval, 5)
	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			if time.Now().After(deadline) {
				return nil, fmt.Errorf("device authorization expired")
			}

			token, pending, err := pollToken(deviceAuth.DeviceCode)
			if err != nil {
				return nil, err
			}
			if pending {
				continue
			}
			return token, nil
		}
	}
}

// deviceAuthResponse ...
type deviceAuthResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// requestDeviceAuth ...
func requestDeviceAuth() (*deviceAuthResponse, error) {
	data := url.Values{}
	data.Set("client_id", clientID)
	data.Set("scope", scopes)

	resp, err := http.PostForm(deviceAuthURL, data)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("device auth failed: %d", resp.StatusCode)
	}

	var result deviceAuthResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}
	return &result, nil
}

// pollToken ...
func pollToken(deviceCode string) (*Token, bool, error) {
	data := url.Values{}
	data.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
	data.Set("client_id", clientID)
	data.Set("device_code", deviceCode)

	resp, err := http.PostForm(tokenURL, data)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	var result struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		Error        string `json:"error"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, false, err
	}

	if result.Error == "authorization_pending" || result.Error == "slow_down" {
		return nil, true, nil
	}
	if result.Error != "" {
		return nil, false, fmt.Errorf("oauth error: %s", result.Error)
	}
	if result.AccessToken == "" {
		return nil, true, nil
	}

	return &Token{
		AccessToken:  result.AccessToken,
		RefreshToken: result.RefreshToken,
		Expiry:       time.Now().Add(time.Duration(result.ExpiresIn) * time.Second),
	}, false, nil
}

// displayCode ...
func displayCode(auth *deviceAuthResponse) {
	if auth.VerificationURIComplete != "" {
		fmt.Printf("To authenticate, visit the following URL in your browser: %s\n", auth.VerificationURIComplete)
	} else {
		fmt.Printf("To authenticate, visit %s and enter code: %s\n", auth.VerificationURI, auth.UserCode)
	}
}
