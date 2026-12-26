# Contributing to Airlock

Use Go 1.26 or later. The library and web example use the standard library.
The race detector requires cgo and a supported C compiler.

## Local checks

Run these commands from the repository root. Use `gofmt` on the Go files
you changed. The normal tests run without a live account or network access.

```sh
go test ./...
go vet ./...
go test -race ./...
```

For public API changes, add consumer-facing tests in `package airlock_test`
or another external test package. Update the [web example](examples/web/),
the [migration guide](docs/migration.md) and executable examples where relevant.
Keep protocol helpers under `internal`.

## Trying local changes in another module

If the application doesn't already depend on Airlock, follow the
[installation instructions](README.md#installation) first. From the
application's module directory, point Go at the absolute path to your
Airlock checkout.

```sh
go mod edit -replace=github.com/apogeekit/airlock=/path/to/airlock
```

Before committing the application, restore its pinned dependency with
`go mod edit -dropreplace=github.com/apogeekit/airlock`.

## Database and provider checks

The PostgreSQL integration test lives in a separate module. Only that
module brings in a PostgreSQL driver. Use a disposable PostgreSQL database
and set `AIRLOCK_TEST_POSTGRES_DSN` to its connection string. The tests
exercise pending logins and authenticated sessions across separate pools.

```sh
psql "$AIRLOCK_TEST_POSTGRES_DSN" -X -v ON_ERROR_STOP=1 -f storage/postgres/schema.sql
psql "$AIRLOCK_TEST_POSTGRES_DSN" -X -v ON_ERROR_STOP=1 -f storage/postgres/sessions.sql
(cd internal/integration/postgres && go test -race -count=1 ./...)
```

The CI database job starts PostgreSQL 17 and applies both migrations.
See [interoperability checks](docs/interop.md) for live discovery and manual
browser checks. Never use personal credentials in test fixtures.

## Sending a change

Explain the user-visible effect and any compatibility or deployment
consequences. Include the checks you ran and call out any untested
assumptions. For a bug fix, add a regression test that fails on the old
behavior. Keep independent changes in focused commits.

Do not attach secrets, callback URLs, tokens or raw request dumps. Use
[the private security process](SECURITY.md) for suspected vulnerabilities.

Maintainers can use the [release checklist](docs/release.md) to prepare a version.
