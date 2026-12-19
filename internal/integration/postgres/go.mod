module github.com/apogeekit/airlock/internal/integration/postgres

go 1.26.0

require (
	github.com/apogeekit/airlock v0.0.0
	github.com/lib/pq v1.12.3
)

replace github.com/apogeekit/airlock => ../../..
