package model

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// DPoPNonceStore holds the latest nonce per HTTPS origin for one OAuth session.
// Use Punycode for internationalized hostnames. The zero value is ready for
// concurrent use. Do not copy a store after first use.
type DPoPNonceStore struct {
	mu       sync.RWMutex
	byOrigin map[string]string
}

func (s *DPoPNonceStore) clone() *DPoPNonceStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return &DPoPNonceStore{byOrigin: maps.Clone(s.byOrigin)}
}

// Get returns the nonce for targetURL's origin, or "" if none is known.
func (s *DPoPNonceStore) Get(targetURL string) (string, error) {
	origin, err := dpopNonceOrigin(targetURL)
	if err != nil {
		return "", err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byOrigin[origin], nil
}

// Set replaces the nonce for targetURL's origin.
func (s *DPoPNonceStore) Set(targetURL string, nonce string) error {
	origin, err := dpopNonceOrigin(targetURL)
	if err != nil {
		return err
	}
	if err := ValidateDPoPNonce(nonce); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byOrigin == nil {
		s.byOrigin = make(map[string]string)
	}
	s.byOrigin[origin] = nonce
	return nil
}

// SameDPoPNonceOrigin reports whether two HTTPS URLs share a nonce store entry.
func SameDPoPNonceOrigin(a, b string) bool {
	first, err := dpopNonceOrigin(a)
	if err != nil {
		return false
	}
	second, err := dpopNonceOrigin(b)
	return err == nil && first == second
}

func dpopNonceOrigin(targetURL string) (string, error) {
	u, err := parseHTTPSURL(targetURL)
	if err != nil {
		return "", fmt.Errorf("DPoP nonce target: %w", err)
	}

	// HTTPS is required, so the host and effective port identify the origin.
	host := u.Hostname()
	// Unicode lowercasing can merge distinct hosts, e.g. İ.example and i.example.
	if strings.ContainsFunc(host, func(r rune) bool { return !isVisibleASCII(r) }) {
		return "", errors.New("DPoP nonce target: use an ASCII or Punycode hostname")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.String()
	} else {
		host = strings.ToLower(host)
	}
	port := strings.TrimLeft(u.Port(), "0")
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(host, port), nil
}

// ValidateDPoPNonce checks the scope-token syntax required by RFC 9449 §8.1.
func ValidateDPoPNonce(nonce string) error {
	if !isScopeToken(nonce) {
		return errors.New("invalid DPoP nonce")
	}
	return nil
}
