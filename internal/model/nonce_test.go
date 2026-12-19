package model

import (
	"sync"
	"testing"
)

func TestDPoPNonceStore(t *testing.T) {
	var store DPoPNonceStore
	check := func(target, want string) {
		t.Helper()
		if got, err := store.Get(target); err != nil || got != want {
			t.Errorf("Get(%q) = (%q, %v), want (%q, nil)", target, got, err, want)
		}
	}

	const par = "https://auth.example/oauth/par"
	const token = "https://auth.example/oauth/token"
	const timeline = "https://pds.example/xrpc/app.bsky.feed.getTimeline"
	check(par, "")
	if err := store.Set(par, "first"); err != nil {
		t.Fatal(err)
	}
	check(par, "first")
	check(token, "first")
	check(timeline, "")

	if err := store.Set(timeline, "pds"); err != nil {
		t.Fatal(err)
	}
	if err := store.Set(token, "next"); err != nil {
		t.Fatal(err)
	}
	check(par, "next")
	check(token, "next")
	check(timeline, "pds")
}

func TestDPoPNonceStoreNormalizesHTTPSOrigins(t *testing.T) {
	var store DPoPNonceStore
	for target, nonce := range map[string]string{
		"HTTPS://AUTH.Example:0443/par?x=1#section": "default",
		"https://auth.example:08443/par":            "alternate",
		"https://[2001:0DB8:0:0::1]:8443/par":       "ipv6",
		"https://XN--BCHER-KVA.example/par":         "punycode",
	} {
		if err := store.Set(target, nonce); err != nil {
			t.Fatal(err)
		}
	}
	for target, want := range map[string]string{
		"https://auth.example":                "default",
		"https://auth.example:443/token":      "default",
		"https://AUTH.example:8443/token?x=2": "alternate",
		"https://auth.example:8444/token":     "",
		"https://[2001:db8::1]:8443/token":    "ipv6",
		"https://[2001:db8::1]/token":         "",
		"https://xn--bcher-kva.example/token": "punycode",
	} {
		if got, err := store.Get(target); err != nil || got != want {
			t.Errorf("Get(%q) = (%q, %v), want (%q, nil)", target, got, err, want)
		}
	}
}

func TestDPoPNonceStoreRejectsInvalidTargets(t *testing.T) {
	var store DPoPNonceStore
	for _, target := range []string{
		"", "/token", "http://auth.example/token", "https:///token",
		"https://user@auth.example/token", "https://auth.example:65536/token",
		"https://İ.example/token", "https://bücher.example/token",
	} {
		if err := store.Set(target, "nonce"); err == nil {
			t.Errorf("Set(%q) succeeded, want an error", target)
		}
		if got, err := store.Get(target); err == nil || got != "" {
			t.Errorf("Get(%q) = (%q, %v), want empty nonce and an error", target, got, err)
		}
	}
}

func TestDPoPNonceStoreRejectsInvalidUpdates(t *testing.T) {
	var store DPoPNonceStore
	const target = "https://auth.example/token"
	if err := store.Set(target, "original"); err != nil {
		t.Fatal(err)
	}
	for _, nonce := range []string{"", "bad nonce", `"quoted"`} {
		if err := store.Set(target, nonce); err == nil {
			t.Errorf("Set accepted invalid nonce %q", nonce)
		}
	}
	if got, err := store.Get(target); err != nil || got != "original" {
		t.Errorf("Get after invalid updates = (%q, %v), want original nonce", got, err)
	}
}

func TestDPoPNonceStoreConcurrentAccess(t *testing.T) {
	var store DPoPNonceStore
	var wg sync.WaitGroup
	for range 32 {
		for _, host := range []string{"auth.example", "pds.example"} {
			wg.Go(func() {
				target := "https://" + host
				if err := store.Set(target, host); err != nil {
					t.Error(err)
					return
				}
				if got, err := store.Get(target); err != nil || got != host {
					t.Errorf("Get(%q) = (%q, %v), want (%q, nil)", target, got, err, host)
				}
			})
		}
	}
	wg.Wait()
}
