// Package identity resolves AT Protocol handles and DIDs independently of
// OAuth. Use Resolve for a verified two-way handle and DID binding.
package identity

import (
	"context"

	"github.com/apogeekit/airlock/internal/client"
	"github.com/apogeekit/airlock/internal/model"
)

var (
	// ErrHandleNotFound indicates that neither DNS nor HTTPS supplied a DID.
	ErrHandleNotFound = client.ErrHandleNotFound
	// ErrHandleConflict indicates conflicting DID records for a handle.
	ErrHandleConflict = client.ErrHandleConflict
)

// Identity contains an account's stable identifier, verified handle and PDS.
type Identity struct {
	DID    string
	Handle string
	PDS    string
}

// DIDDocument contains the identifier and unverified service and alias claims.
type DIDDocument = model.DIDDocument

// DIDService describes a service declared in a DID document.
type DIDService = model.DIDService

// Resolve checks that the DID document claims the handle and identifies a PDS.
func Resolve(ctx context.Context, handle string) (*Identity, error) {
	id, err := client.Resolver().ResolveIdentity(ctx, handle)
	if err != nil {
		return nil, err
	}
	return &Identity{DID: id.DID, Handle: id.Handle.String(), PDS: id.PDS}, nil
}

// ResolveHandle finds a DID via DNS and HTTPS. It does not check the reverse
// link from the DID document. Use Resolve for that check.
func ResolveHandle(ctx context.Context, handle string) (string, error) {
	return client.Resolver().ResolveHandle(ctx, handle)
}

// ResolveDID fetches a did:plc or hostname-only did:web document and checks
// that its ID matches did exactly.
func ResolveDID(ctx context.Context, did string) (*DIDDocument, error) {
	return client.Resolver().ResolveDID(ctx, did)
}
