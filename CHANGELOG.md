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
- Share pending logins and authenticated sessions with independent
  [PostgreSQL stores](docs/storage.md#optional-postgresql-stores) or use
  `storage.TransactionCipher` and `storage.SessionCipher` in custom adapters.
- Set an optional absolute lifetime and rotate PostgreSQL session encryption
  keys gradually with `postgres.NewSessionStoreWithConfig`.
- Choose `NewSignIn` for limited stores. Full clients check refresh and nonce
  support during initialization. Network policy is independent of `APP_ENV`
  and `http.DefaultTransport`.

This changes the pre-release import paths and method signatures. Follow
[the migration guide](docs/migration.md) and [deployment checklist](docs/deployment.md).

[Interoperability checks](docs/interop.md) cover live discovery and a local
reference-PDS sign-in, refresh, authenticated account request and logout.
Hosted browser sign-in remains unverified.
