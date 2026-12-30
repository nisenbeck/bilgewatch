# Concepts

Bilgewatch has two parts. Agents read what is installed on each server and send lists of it. Bilgewatch compares these lists with the vulnerability data and shows the result.

## Terms

| Term | Meaning |
|---|---|
| Target | One thing that Bilgewatch examines: an image, a container, a directory, a host or a registry image |
| Finding | One problem in one target, for example a CVE in a package or a dangerous container setting |
| Issue | A combination of findings that gives an attacker a way in or a way to go further |
| Exception | An accepted risk with a reason and, if you want, an end date |
| Agent | The program that reads a server and sends its reports. The server with Bilgewatch has a local agent |
| Candidate | A newer version of an image that Bilgewatch scans before you change to it |

## Components

```mermaid
flowchart LR
    browser([Browser]) --> nginx

    subgraph host["Server with Bilgewatch"]
        nginx["Reverse proxy"]
        subgraph compose["Docker Compose"]
            bw["bilgewatch<br/>login, web interface, scans, database"]
            agents["agents<br/>receives the reports"]
            local["local-agent"]
            proxy["docker-proxy<br/>read-only queries"]
            ports["host-ports"]
            backup["backup"]
        end
        docker[("Docker socket")]
        files[("Package data of the server")]
        backups[("Folder backup/")]
    end

    subgraph other["Other server"]
        agent["bilgewatch-agent"]
        dproxy["Docker proxy of the agent"]
        odocker[("Docker socket,<br/>if available")]
        ofiles[("Package data")]
    end

    internet(["Vulnerability data,<br/>registries"])

    nginx -- "Port 8088, login" --> bw
    nginx -- "Port 8089, one token for each server" --> agents
    agents -- "Files in a shared folder" --> bw
    local -- "Files in a shared folder" --> bw
    local --> proxy --> docker
    local --> files
    local --> ports
    bw --> backup --> backups
    bw --> internet
    agent -- "HTTPS with its own token" --> nginx
    agent --> dproxy --> odocker
    agent --> ofiles
```

The arrows show which part opens the connection or gives the data. No arrow goes from Bilgewatch to a different server, because Bilgewatch cannot start anything there.

| Service | Task | Access |
|---|---|---|
| `bilgewatch` | Login, web interface, comparison with the vulnerability data, database | Internet and its own data. No Docker and no files of the server |
| `local-agent` | Reads the server on which Bilgewatch runs | Docker only through the proxy. Package data, `/usr`, `/opt` and the start times of the services read-only |
| `docker-proxy` | Permits only read queries to Docker and removes environment variables | Docker socket and `/etc` read-only, no network |
| `host-ports` | Lists the open ports of the server and their services | Network of the server, no files and no Docker |
| `agents` | Receives the reports of other servers, checks them and stores them | Its own port and network, no database |
| `backup` | Writes the backups | Folder `backup/`, no network |

[Security](security.md) explains why the services are separate.

## From a package to a finding

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as Bilgewatch
    participant D as Vulnerability data

    A->>A: Read packages, images and containers
    A->>B: Report with packages, containers, missing updates and programs without a package
    loop for each new image
        A->>A: List the contents with Trivy and Syft, look for secrets
        A->>B: List of the image
    end
    B->>B: Plan a scan for all new targets
    B->>D: Load the current data
    B->>B: Compare the lists with Trivy and Grype
    B->>B: Compare the result with the last scan: new, open, resolved
    Note over B: Again each night at 03:00,<br/>because new vulnerabilities become known
```

The agent reads each image only one time, because the contents of an image do not change. The nightly scan does not need the agent. The stored list is sufficient.

The local agent looks for changes each minute. The agents of other servers do this each hour. Bilgewatch itself reads registry images and candidates.

## What "fix" means

The vulnerability data only tells which version corrects a problem. If you can get this version depends on the target.

```mermaid
flowchart TD
    start{"Is there a<br/>corrected version?"}
    start -- no --> none["No fix"]
    start -- yes --> kind{"Where is the<br/>vulnerability?"}
    kind -- "Package on a server" --> source{"Do the package sources<br/>of the server have it?"}
    source -- yes --> yes["Fix available"]
    source -- no --> nosource["Fix not in sources"]
    kind -- "System package in an image" --> yes
    kind -- "Program or library" --> upstream["Fixed upstream"]
```

| Label | What to do |
|---|---|
| Fix available | On a server, install the updates. For an image, pull the new image or build your own image again |
| Fixed upstream | For an image of a different maker, wait for a new version. In your own project, update the dependency |
| Fix not in sources | Usually the package is from an older release. If the page "Missing updates" shows it below "Packages without a source", remove it if nothing uses it. In other cases, the update often comes some hours later |

The check of the package sources needs current package lists. If the lists are missing or older than three days, Bilgewatch uses the vulnerability data only. This is also true for the kernel, because a new kernel is a new package for apt and not an update of the old one.

## Where the data is

| Location | Contents |
|---|---|
| Volume `data` | Database with findings, settings and audit log. Last reports of all servers, registry logins and vulnerability data. A separate file has the users and sessions |
| Volume `local-in` | Reports of the local agent, until Bilgewatch reads them |
| Volume `agent-in` | Reports of other servers, until Bilgewatch reads them |
| Volume `agent-auth` | Hashes of the valid codes and tokens |
| Volume `local-agent` | Lists of the local agent and the Java database of Trivy |
| Volumes `docker-ro`, `host-ports` and `backup-io` | Sockets that connect the services. They contain no data |
| Folder `backup/` | Daily backups of the database |

Docker Compose puts the project name before the name of each volume, for example `bilgewatch_data`.
