package client

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewRejectsRedirects(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/target" {
					t.Error("client followed redirect")
					return
				}
				http.Redirect(w, r, "/target", status)
			}))
			defer server.Close()

			req, err := http.NewRequest(http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			for name, client := range map[string]*Client{
				"transport": NewHttpClient(server.Client().Transport),
			} {
				t.Run(name, func(t *testing.T) {
					_, err := client.Do(req)
					if !errors.Is(err, ErrRedirect) {
						t.Fatalf("expected ErrRedirect, got %v", err)
					}
				})
			}
		})
	}
}

func TestRejectsNonHTTPSRequests(t *testing.T) {
	for _, endpoint := range []string{"http://example.com", "ftp://example.com", "//example.com/path"} {
		for name, client := range map[string]*Client{
			"constructor": NewHttpClient(nil),
			"zero value":  {},
		} {
			t.Run(name+"/"+endpoint, func(t *testing.T) {
				req, err := http.NewRequest(http.MethodGet, endpoint, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := client.Do(req); !errors.Is(err, ErrHTTPSRequired) {
					t.Fatalf("got %v, want ErrHTTPSRequired", err)
				}
			})
		}
	}
}

func TestRejectsNonHTTPSRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/target", http.StatusFound)
	}))
	defer server.Close()

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewHttpClient(server.Client().Transport).Do(req)
	if !errors.Is(err, ErrHTTPSRequired) {
		t.Fatalf("got %v, want ErrHTTPSRequired", err)
	}
}

func TestNewAllowsSuccess(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := NewHttpClient(server.Client().Transport).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", resp.StatusCode)
	}
}
