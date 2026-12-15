# Airlock

Work-in-progress Go library for AT Protocol OAuth. It resolves and verifies
identities, discovers OAuth metadata, and builds client metadata and public JWKs.
The OAuth authorization flow is not implemented yet.

Pass a `model.ClientConfig` to `model.NewClientMetadata`:

```go
metadata, err := model.NewClientMetadata(publicKeySEC1, model.ClientConfig{
    BaseURL:    "https://backend.example",
    ClientName: "Example App",
    Scope:      "atproto",
})
```

`Scope` is a space-separated list and must include `atproto`. Use `atproto`
alone for sign-in only. Include `transition:generic` if you declare
`transition:chat.bsky`. See the
[AT Protocol OAuth specification](https://atproto.com/specs/oauth#authorization-scopes).

## Pending logins

Use `storage.TransactionStore` to bind pending logins to a browser session.
Save each transaction after the pushed authorization request, then call `Take`
with the same session ID and the callback's `state`. Each login can be taken
once, and a callback from another browser cannot consume it.

`storage.NewMemoryTransactionStore()` keeps transactions in one process only.
They are lost on restart. A durable implementation will need explicit support
for restoring the DPoP private key and nonces: ordinary JSON omits both.

## Checks

Requires Go 1.26 or later. The race check also requires cgo and a supported C compiler.

```sh
go test ./...
go vet ./...
go test -race ./...
```
