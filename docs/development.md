# Development

Bilgewatch is one Go program without cgo. It contains the server, the agent and the web interface. The web interface is plain JavaScript and has no build step. SQLite stores the data.

## Structure

| Path | Contents |
|---|---|
| `main.go` | Start of all commands |
| `internal/agent/` | Agent: examines a server, sends the report, installs itself. Read-only proxy for the Docker socket |
| `internal/ingest/` | Accepts the reports of the agents |
| `internal/docker/` | Reads images, containers and volumes from Docker |
| `internal/scan/` | Starts Trivy, Syft and Grype and reads their results |
| `internal/server/` | API, login, database, scans, issues, updates and backups |
| `internal/common/` | Small functions for all packages |
| `web/` | Web interface. The program contains these files |
| `ui/` | Browser tests with Playwright |
| `docs/` | Documentation and nginx templates |

The agent and `internal/ingest` do not use `internal/server`. Thus, the code that runs on other servers and the code that strangers can reach stay small and separate. Keep these limits:

```mermaid
flowchart LR
    main[main.go] --> server
    server[server] --> ingest
    ingest[ingest] --> agent
    agent[agent] --> scan[scan]
    agent --> docker[docker]
```

All containers start the same program with a different command: `serve`, `local-agent`, `socket-proxy`, `host-ports`, `agent-ingest` or `backup-keeper`.

## Build

```sh
docker compose up -d --build
```

This command builds the image from the source and starts it. Go is not necessary on your computer.

## Tests

Only Docker is necessary for the tests:

```sh
docker build --target build .   # Unit tests
ui/run.sh                       # Browser tests in Chromium, with fixed test data
UI_BROWSER=firefox ui/run.sh    # The same in Firefox. Use webkit for the engine of Safari
ui/run.sh -k updates            # Only the tests with this text in their name
```

With Go on your computer, you can also use `go vet ./...` and `go test ./...`.

GitHub runs the unit tests and the Chromium tests for each push to `main` and each pull request. It builds an image only if all tests pass.

## Rules

- Write the interface, comments and documentation in simple English.
- Do not add a dependency if a small function is sufficient.
- Bilgewatch must not get write access to Docker or to a monitored server.
- If a change adds an outgoing connection, a stored secret or new data in a report, update [Security](security.md).
- Do not put real host names, addresses or reports into tests.

## Updates

An update must not lose data, and it must not need manual work within the first number of the version.

`internal/server/db.go` has the schema of version 1.0.0. `TestFirstSchema` prevents a change of it. To change the database, add SQL to the end of `dbSteps`, or to `userSteps` for `users.db`. A new database gets the same steps, so all databases are equal.

At the start, Bilgewatch does the missing steps. First it makes a copy of the database. All steps are one transaction: if one fails, Bilgewatch does not start and the database stays as it was. A backup of an older version gets the same steps during the restore.

Agents can be older than the server. The server accepts their reports, and a missing field means "not examined". Increase `Protocol` only together with the first number of the version.

Before a release, install the last release, add data, and do the update.

## Dependencies

Dependabot opens pull requests for new versions of Trivy, Syft, Grype, Go, Alpine, the Go modules and the GitHub actions each Monday. After the merge, the image `edge` has the change. Servers with the tag `1` get it with the next release.

The image `edge` is also built each Monday to get the current Alpine packages. The other images get them only with a new release.

## Releases

Before each release, do a code review and a security review of all changes since the last tag. Correct the findings first. Compare the documentation with the changes.

A tag with a message is sufficient. The workflow tests the code, builds the image and makes the release on GitHub. The message becomes the text of the release:

```sh
git tag -a v1.2.3 -m "Short description of the changes"
git push origin v1.2.3
```

| Number | Increase it for |
|---|---|
| First | A change that needs manual work during the update |
| Second | New functions |
| Third | Corrections |
