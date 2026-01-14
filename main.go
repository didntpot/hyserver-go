package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"

	"github.com/didntpot/hyserver-go/hytale"
	"github.com/didntpot/hyserver-go/hytale/auth"
	"github.com/didntpot/hyserver-go/hytale/auth/oauth"
	"github.com/pelletier/go-toml/v2"
)

type config struct {
	Server struct {
		Address string
	}
}

func main() {
	slog.SetLogLoggerLevel(slog.LevelDebug)

	conf := readConfig()
	token := tokenSource()
	session, identity, err := sessionFromToken(token.AccessToken)
	if err != nil {
		panic(fmt.Errorf("failed to create session: %v", err))
	}

	cfg := hytale.ListenConfig{
		AuthMode:      hytale.AuthModeAuthenticated,
		SessionToken:  session,
		IdentityToken: identity,
	}
	listener, err := cfg.Listen(conf.Server.Address)
	if err != nil {
		panic(fmt.Errorf("failed to listen: %v", err))
	}
	defer listener.Close()

	for {
		conn, err := listener.Accept()
		if err != nil {
			slog.Error("accept error", "err", err)
			continue
		}
		go handle(conn)
	}
}

// readConfig ...
func readConfig() config {
	c := config{}
	data, err := os.ReadFile("config.toml")
	if err == nil {
		_ = toml.Unmarshal(data, &c)
	}
	if c.Server.Address == "" {
		c.Server.Address = ":5001"
	}
	return c
}

// tokenSource ...
func tokenSource() *oauth.Token {
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}

	token := new(oauth.Token)
	data, err := os.ReadFile("token.tok")
	if err == nil {
		_ = json.Unmarshal(data, token)
	}

	if !token.Valid() {
		slog.Info("requesting authentication")
		token, err = oauth.RequestDeviceToken(context.Background())
		check(err)
		slog.Info("authentication successful")
	} else {
		slog.Info("using cached token")
	}

	data, _ = json.Marshal(token)
	_ = os.WriteFile("token.tok", data, 0644)
	return token
}

// sessionFromToken ...
func sessionFromToken(accessToken string) (sessionToken, identityToken string, err error) {
	client := auth.NewClient()

	profiles, err := client.GetProfiles(accessToken)
	if err != nil {
		return "", "", fmt.Errorf("get profiles: %w", err)
	}
	if len(profiles) == 0 {
		return "", "", fmt.Errorf("no profiles found")
	}

	session, err := client.CreateSession(accessToken, profiles[0].UUID)
	if err != nil {
		return "", "", fmt.Errorf("create session: %w", err)
	}

	return session.SessionToken, session.IdentityToken, nil
}

// handle ...
func handle(conn *hytale.Conn) {
	defer conn.Close()

	data := conn.GameData()
	log := slog.Default().With("player", data.Username, "uuid", data.UUID)
	log.Info("player connected")

	for {
		pk, err := conn.ReadPacket()
		if err != nil {
			log.Debug("read error", "err", err)
			return
		}

		_ = pk
		// log.Debug("packet", "type", fmt.Sprintf("%T", pk))
	}
}
