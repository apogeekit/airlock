package airlock

import "net/http"

// MetadataHandler serves the public client document used for authorization.
// Mount it at GET {BaseURL}/oauth/client-metadata.json without authentication
// or redirects. A reverse proxy must preserve that public URL.
func (c *oauthClient) MetadataHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(c.metadata)
		}
	})
}
