package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/apogeekit/airlock/client"
	"github.com/apogeekit/airlock/httpclient"
	"github.com/apogeekit/airlock/model"
	"github.com/apogeekit/airlock/storage"
)

const scope = "atproto"

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	origin := os.Getenv("AIRLOCK_PUBLIC_ORIGIN")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Host != u.Hostname() ||
		(u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return errors.New("AIRLOCK_PUBLIC_ORIGIN must be a public HTTPS origin without an explicit port")
	}
	key, err := readSigningKey(os.Getenv("AIRLOCK_SIGNING_KEY_FILE"))
	if err != nil {
		return err
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		return errors.New("could not encode the signing key's public component")
	}
	metadata, err := model.NewClientMetadata(publicKey, model.ClientConfig{
		BaseURL: origin, ClientName: "Airlock Web Example", Scope: scope,
	})
	if err != nil {
		return errors.New("could not build Airlock client metadata")
	}
	sessions := storage.NewMemorySessionStore()
	oauth, err := client.NewATProtoOAuthClient(
		httpclient.NewHttpClient(nil),
		net.DefaultResolver,
		client.WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()),
		client.WithSessionStore(sessions),
	)
	if err != nil {
		return errors.New("could not configure the Airlock client")
	}
	app := &webApp{oauth: oauth, sessions: sessions, metadata: metadata}
	server := &http.Server{
		Addr:              "127.0.0.1:8787",
		Handler:           app.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       time.Minute,
	}
	log.Print("Listening on 127.0.0.1:8787")
	return server.ListenAndServe()
}

func readSigningKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("could not read AIRLOCK_SIGNING_KEY_FILE")
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "EC PRIVATE KEY" {
		return nil, errors.New("AIRLOCK_SIGNING_KEY_FILE must contain a SEC 1 EC PRIVATE KEY PEM block")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil || key.Params().Name != "P-256" {
		return nil, errors.New("AIRLOCK_SIGNING_KEY_FILE must contain a P-256 private key")
	}
	return key, nil
}
