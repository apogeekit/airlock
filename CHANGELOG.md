# Changelog

## Unreleased · v0.1.0 candidate

Airlock provides confidential AT Protocol OAuth sign-in and authenticated
JSON XRPC for Go 1.26 web applications.

- Create a concrete client with `airlock.New` and publish its configured
  client metadata with `MetadataHandler`.
- Receive a verified account and a fresh, persisted session ID on callback.
  Keep credentials out of application handlers.
- Resolve identities and discover providers independently through `identity`
  and `discovery`.
- Persist pending logins with `storage.TransactionCipher` or the PostgreSQL
  adapter. Use `storage.SessionCipher` for encrypted authenticated sessions.
- Choose `NewSignIn` for limited stores. Full clients check refresh and nonce
  support during initialization. Network policy is independent of `APP_ENV`
  and `http.DefaultTransport`.

This changes the pre-release import paths and method signatures. Follow
[the migration guide](docs/migration.md) and [deployment checklist](docs/deployment.md).
The supplied PostgreSQL store handles pending logins only.

[Interoperability checks](docs/interop.md) cover live discovery and a local
reference-PDS sign-in, refresh, authenticated account request and logout.
Hosted browser sign-in remains unverified.
