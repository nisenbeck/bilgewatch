# Bilgewatch

Self-hosted vulnerability management for Docker servers. One Go program without cgo, SQLite, plain JavaScript without a build step.

Read these files before you change something in their area:

- [docs/development.md](docs/development.md): folders, build, tests, releases
- [docs/security.md](docs/security.md): trust boundaries. **These are requirements, not only a description**
- [docs/concepts.md](docs/concepts.md): terms and components
- [docs/detection.md](docs/detection.md): what Bilgewatch finds, and how it counts

## Security rules

Bilgewatch knows the weak points of all servers. An attack on it would be a disaster. Thus these rules have priority over functions and comfort:

- Bilgewatch only reads. It gets no write access to Docker or to a server, and it never starts a command on a monitored server.
- Only `docker-proxy` and the proxy service of the agent have the Docker socket. A new query needs an entry in the list of permitted queries, and the answer must contain only the necessary fields.
- All data from agents, images, registries and feeds is hostile. Check it at the entry with limits for size and number. Show it only as text, never as HTML.
- `internal/ingest` and `internal/agent` do not import `internal/server`. The ingest gets no database and no Docker.
- Each new API route needs a login. Each change needs the role admin and an entry in the audit log (`a.change`).
- Use placeholders in SQL. Start programs with a list of arguments, never with a shell. Do not log secrets.
- The reverse proxy does TLS. Do not trust a header of it for the login.
- Do not make the CSP, the container rights or the checksums in `Dockerfile` and the workflows weaker.
- If a change moves a trust boundary, first ask the maintainer. Then update `docs/security.md` in the same commit.

## Code

- Write the smallest solution that is correct. Prefer the standard library. A new dependency needs a good reason.
- No solutions for only one installation.
- Support Debian and Ubuntu as servers. Other distributions get only the checks of Docker.
- Handle each error. If a check cannot run, show this. An empty result must not look like a safe result.
- Comments tell why, not what. Write them only if the code does not show it.
- If the code of the agent changes, `TestAgentRevision` fails. Its comment tells what to do.
- In commands and instructions for servers, use `apt-get`, not `apt`.

## Updates

Since version 1.0.0, other people use Bilgewatch. If an update loses data or needs manual work, they stop to update. Thus these rules are as important as the security rules:

- An update never loses data. Findings, history, exceptions, ratings, settings, hosts, users and backups stay.
- Within the first number of the version, `docker compose pull` and `docker compose up -d` are sufficient. The Compose file, the `.env` file and the agents of earlier versions continue to work.
- The schema of the database changes only with a new step in `dbSteps` or `userSteps`. Do not change the first schema or a step that is in a release. Each step gets a test with data.
- The format of a report only gets new, optional fields. If an old agent does not send a field, the server shows "not examined" and keeps the findings.
- Do not remove or rename a setting, a variable, a volume, a mount, a command or a path of the agent. If this is necessary, keep the old one until the next first number, and write it into the release notes.

[docs/development.md](docs/development.md#updates) has the details.

## Texts

- Interface, documentation, comments and commit messages are in simple English: short sentences, active voice, no em or en dashes.
- The documentation is for strangers. It has no real host names, addresses, reports or other private data. This is also applicable to tests.
- Update `docs/` in the same commit as the function. `README.md` stays short and links to `docs/`.

## Tests

- Each correction and each function gets a test. A test for a bug must fail without the correction.
- Before a commit, run all of these. Only Docker is necessary:

  ```sh
  docker build --target build .   # Unit tests. The workflow also runs gofmt and go vet
  ui/run.sh                       # Interface tests in Chromium
  ```

- Change the interface only together with `ui/test_ui.py`. Before a release, also run the tests with `UI_BROWSER=firefox` and `UI_BROWSER=webkit`.
- Look at a changed page in a browser, in light and dark mode and with a narrow window.

## Commits and releases

- Work on a branch. Commit to `main`, push, tag or deploy only if the maintainer asks for it.
- Never commit secrets, `.env`, backups or review reports.
- Before each release:
  1. Do a code review of all changes since the last tag.
  2. Do a security review of the same changes against `docs/security.md`.
  3. Correct the findings, or write down in `docs/security.md` why a risk stays.
  4. Compare `docs/` with the changes.
  5. Run all tests in all three browsers.
  6. Do the update from the last release with real data, and compare the data before and after it.
- [docs/development.md](docs/development.md#releases) tells how to make a release and how to select the number.
