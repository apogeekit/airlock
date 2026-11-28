package client

import (
	"context"
	"fmt"
	"strings"
)

// TXTResolver looks up DNS TXT records.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// ResolveHandleDNS returns the unique nonempty did= value from the handle's
// _atproto TXT records.
func ResolveHandleDNS(
	ctx context.Context,
	resolver TXTResolver,
	handle string,
) (string, error) {
	// Use an absolute name to skip the resolver's DNS search suffixes.
	records, err := resolver.LookupTXT(ctx, "_atproto."+handle+".")
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via DNS: look up TXT records: %w", handle, err)
	}

	var did string
	for _, record := range records {
		value, ok := strings.CutPrefix(record, "did=")
		if !ok || value == "" {
			continue
		}
		if did != "" && did != value {
			return "", fmt.Errorf("resolve handle %q via DNS: conflicting DID records", handle)
		}
		did = value
	}
	if did == "" {
		return "", fmt.Errorf("resolve handle %q via DNS: no DID record found", handle)
	}
	return did, nil
}
