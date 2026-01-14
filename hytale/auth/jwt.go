package auth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Validator ...
type Validator struct {
	client       *Client
	issuer       string
	audience     string
	jwksCache    *JWKS
	jwksCacheAt  time.Time
	jwksCacheTTL time.Duration
	mu           sync.RWMutex
}

// IdentityClaims ...
type IdentityClaims struct {
	jwt.RegisteredClaims
	Username string `json:"username"`
	Scope    string `json:"scope"`
}

// SessionClaims ...
type SessionClaims struct {
	jwt.RegisteredClaims
}

// AccessClaims ...
type AccessClaims struct {
	jwt.RegisteredClaims
	Username string `json:"username"`
	IP       string `json:"ip"`
	Cnf      *Cnf   `json:"cnf,omitempty"`
}

// Cnf ...
type Cnf struct {
	X5tS256 string `json:"x5t#S256"`
}

// NewValidator ...
func NewValidator(client *Client, issuer, audience string) *Validator {
	return &Validator{
		client:       client,
		issuer:       issuer,
		audience:     audience,
		jwksCacheTTL: 5 * time.Minute,
	}
}

// ValidateIdentity ...
func (v *Validator) ValidateIdentity(tokenString string) (*IdentityClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &IdentityClaims{}, v.keyFunc)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}

	claims, ok := token.Claims.(*IdentityClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid claims")
	}

	if claims.Issuer != v.issuer {
		return nil, fmt.Errorf("issuer: expected %s, got %s", v.issuer, claims.Issuer)
	}

	return claims, nil
}

// ValidateSession ...
func (v *Validator) ValidateSession(tokenString string) (*SessionClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &SessionClaims{}, v.keyFunc)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}

	claims, ok := token.Claims.(*SessionClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid claims")
	}

	return claims, nil
}

// ValidateAccess ...
func (v *Validator) ValidateAccess(tokenString string, certFingerprint string) (*AccessClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &AccessClaims{}, v.keyFunc)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}

	claims, ok := token.Claims.(*AccessClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid claims")
	}

	if claims.Issuer != v.issuer {
		return nil, fmt.Errorf("issuer: expected %s, got %s", v.issuer, claims.Issuer)
	}

	if len(claims.Audience) > 0 && claims.Audience[0] != v.audience {
		return nil, fmt.Errorf("audience: expected %s, got %s", v.audience, claims.Audience[0])
	}

	if claims.Cnf != nil && claims.Cnf.X5tS256 != "" && certFingerprint != "" {
		if claims.Cnf.X5tS256 != certFingerprint {
			return nil, fmt.Errorf("certificate binding mismatch")
		}
	}

	return claims, nil
}

// HasScope ...
func (c *IdentityClaims) HasScope(required string) bool {
	for _, s := range strings.Split(c.Scope, " ") {
		if s == required {
			return true
		}
	}
	return false
}

// keyFunc ...
func (v *Validator) keyFunc(token *jwt.Token) (any, error) {
	kid, ok := token.Header["kid"].(string)
	if !ok {
		return nil, fmt.Errorf("no kid in header")
	}

	jwks, err := v.getJWKS()
	if err != nil {
		return nil, err
	}

	for _, key := range jwks.Keys {
		if key.Kid == kid {
			return parseJWK(key)
		}
	}

	return nil, fmt.Errorf("key %s not found", kid)
}

// getJWKS ...
func (v *Validator) getJWKS() (*JWKS, error) {
	v.mu.RLock()
	if v.jwksCache != nil && time.Since(v.jwksCacheAt) < v.jwksCacheTTL {
		defer v.mu.RUnlock()
		return v.jwksCache, nil
	}
	v.mu.RUnlock()

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.jwksCache != nil && time.Since(v.jwksCacheAt) < v.jwksCacheTTL {
		return v.jwksCache, nil
	}

	jwks, err := v.client.GetJWKS()
	if err != nil {
		return nil, err
	}

	v.jwksCache = jwks
	v.jwksCacheAt = time.Now()
	return jwks, nil
}

// parseJWK ...
func parseJWK(key JWK) (any, error) {
	switch key.Kty {
	case "OKP":
		return parseOKPKey(key)
	case "EC":
		return parseECKey(key)
	case "RSA":
		return parseRSAKey(key)
	default:
		return nil, fmt.Errorf("unsupported key type: %s", key.Kty)
	}
}

// parseOKPKey ...
func parseOKPKey(key JWK) (any, error) {
	if key.Crv != "Ed25519" {
		return nil, fmt.Errorf("unsupported OKP curve: %s", key.Crv)
	}
	return parseEd25519PublicKey(key.X)
}

// parseEd25519PublicKey ...
func parseEd25519PublicKey(x string) (ed25519.PublicKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(x)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid key size: %d", len(b))
	}
	return b, nil
}

// parseECKey ...
func parseECKey(key JWK) (*ecdsa.PublicKey, error) {
	xBytes, err := base64.RawURLEncoding.DecodeString(key.X)
	if err != nil {
		return nil, fmt.Errorf("decode x: %w", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(key.Y)
	if err != nil {
		return nil, fmt.Errorf("decode y: %w", err)
	}

	var curve elliptic.Curve
	switch key.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("unsupported curve: %s", key.Crv)
	}

	return &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}

// parseRSAKey ...
func parseRSAKey(key JWK) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(key.N)
	if err != nil {
		return nil, fmt.Errorf("decode n: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(key.E)
	if err != nil {
		return nil, fmt.Errorf("decode e: %w", err)
	}

	var e int
	for _, b := range eBytes {
		e = e<<8 + int(b)
	}

	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: e,
	}, nil
}

// CertFingerprint ...
func CertFingerprint(certDER []byte) string {
	hash := sha256.Sum256(certDER)
	return base64.RawURLEncoding.EncodeToString(hash[:])
}
