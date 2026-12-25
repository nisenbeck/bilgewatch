# Bilgewatch

Bilgewatch is a self-hosted web portal that finds security problems on Docker hosts and Linux servers. It examines images, containers, directories and the packages of each server. It repeats the scans on a schedule, records what is new and what is resolved, and shows the next steps.

> **Why "Bilgewatch"?** The bilge is the lowest part of a ship, where water collects and nobody sees it. A bilge watch looks there regularly and finds a leak before it becomes dangerous. Bilgewatch does the same for your servers.

![Cross-section of a ship: containers on the deck and in the hold, and below them the bilge, where water collects. The lamp of the bilge watch lights it](docs/images/bilge.svg)

[Trivy](https://trivy.dev) does the vulnerability scans. [Syft](https://github.com/anchore/syft) and [Grype](https://github.com/anchore/grype) find programs that are in an image without a package, for example PHP, Node.js and Redis in the official images.

![The dashboard shows a sign of an attack, the open issues and the most urgent findings](docs/images/dashboard.png)

## What you get

- **Findings:** vulnerabilities, secrets, dangerous container settings and signs of an attack, for all servers in one place.
- **Issues:** combinations of problems that give an attacker a way in, for example an open port, an exploited CVE and a mounted Docker socket.
- **Actions:** newer images, missing package updates, software without support and unused images and volumes, often with the command to use.
- **Map:** the path from a host through its containers and images to a package or a CVE.
- **Other servers:** a small agent sends reports from Debian and Ubuntu servers, with or without Docker. On other distributions, it examines the images and containers. Bilgewatch never connects to these servers.
- **Accounts:** a login with roles, a second factor and an audit log.

![The map shows the paths from the hosts through projects and containers to the images](docs/images/map.png)

The screenshots show test data.

Bilgewatch only reads. It does not install updates and does not change containers.

## Supported systems

Bilgewatch focuses on Debian and Ubuntu. Only there does it examine the server itself: its packages, its missing updates and signs of an attack. On other distributions, it examines only Docker or Podman and the directories that you add.

This applies to the servers, not to the images. Bilgewatch examines images of all distributions that Trivy knows, for example Alpine, Red Hat, Rocky Linux and SUSE. [Distributions](docs/agents.md#distributions) has the details.

## Quick start

You need Docker with the Compose plugin on an amd64 server, and approximately 10 GB of free disk space. The steps are for Debian and Ubuntu. For a different distribution, read [Installation](docs/installation.md#other-distributions) first.

```sh
git clone https://github.com/nisenbeck/bilgewatch.git
cd bilgewatch
docker compose pull
docker compose up -d
docker compose exec bilgewatch bilgewatch admin anna     # make the first admin
```

Replace `anna` with your user name. The last command shows a link. Open it, set your password and then set up the second factor. If the server has no browser, first open an [SSH tunnel](docs/installation.md#first-start).

The web interface is at <http://127.0.0.1:8088>. For permanent access from other computers, you need a [reverse proxy with HTTPS](docs/reverse-proxy.md).

## Documentation

| Document | Contents |
|---|---|
| [Concepts](docs/concepts.md) | The components, the path from a package to a finding, and the most important terms |
| [Installation](docs/installation.md) | Requirements, first start, updates and removal |
| [Configuration](docs/configuration.md) | Variables, scan settings, private registries and additional targets |
| [Reverse proxy](docs/reverse-proxy.md) | HTTPS, host names and the nginx templates |
| [Agents](docs/agents.md) | Monitoring of other servers |
| [User guide](docs/user-guide.md) | The pages, the priorities and the daily work |
| [Detection](docs/detection.md) | What Bilgewatch finds, how it counts, and what it cannot see |
| [Administration](docs/administration.md) | Users, audit log, backup, restore and monitoring |
| [Security](docs/security.md) | Access rights, trust boundaries, stored data and outgoing connections |
| [Troubleshooting](docs/troubleshooting.md) | Frequent problems and their solutions |
| [Development](docs/development.md) | Build, tests and releases |

## Limits

Bilgewatch does not replace an EDR system. It reads files and settings, not processes or network connections. A result without findings does not prove that a system is safe. Read [what Bilgewatch cannot see](docs/detection.md#limits) before you rely on it.

## License

Bilgewatch has the [Apache License 2.0](LICENSE). You can use, change and distribute it, also commercially. Keep the license and the file [NOTICE](NOTICE).

## Third-party software

The image contains Trivy, Syft and Grype, all with the Apache 2.0 license. The page "Third-party tools" in the settings shows their versions, their licenses and the data sources. The fonts Archivo and IBM Plex Mono in `web/fonts` have the SIL Open Font License.

The image has the licenses of all Go modules in `/usr/share/licenses/bilgewatch`.

The logos in `web/icons.js` come from [Simple Icons](https://simpleicons.org). The file names the license of each logo. The logos are trademarks of their owners. They only show which software is in an image, and there is no connection between their owners and Bilgewatch.
