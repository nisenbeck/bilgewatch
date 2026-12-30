# Agents

An agent monitors a different server, with or without Docker. It sends reports to Bilgewatch. Bilgewatch never connects to the server and cannot start anything there.

The container `local-agent` is the same program. It examines the server on which Bilgewatch runs. Thus Bilgewatch examines all servers in the same way. The local agent needs no registration.

## Requirements

- Linux on amd64 with systemd 247 or newer. [Distributions](#distributions) shows what the agent examines.
- An outgoing HTTPS connection to Bilgewatch.
- For servers with Docker: approximately 260 MB for Trivy and Syft. During the scan of an image, the agent also needs the size of this image. For images with Java, it loads a database of approximately 1.6 GB one time.

## Distributions

| System | Packages, updates and system files | Images and containers |
|---|---|---|
| Debian 11 or newer, Ubuntu 22.04 or newer | Yes | Yes |
| Other distributions, for example Rocky Linux 9 | No | Yes |

Bilgewatch focuses on Debian and Ubuntu, because the checks of a server use the data of dpkg and apt.

Without dpkg, the agent examines only Docker and the [directories](#directories) that you add. The page Hosts shows the label "Host not examined" for such a server. Bilgewatch then does not find vulnerabilities, missing updates or signs of an attack on the server itself. It continues to look for new programs in the containers.

The distribution of the images is not important. Bilgewatch also examines images with Alpine, Red Hat, Rocky Linux or SUSE on a Debian server.

If a server sent its packages before and then stops to send them, the dashboard shows a warning. The warning and the earlier findings stay until the packages arrive again or you delete the server.

### Podman and other container programs

The agent also works with Podman, because Podman has the same interface as Docker. The agent looks for it at `/var/run/docker.sock`. The package `podman-docker` makes this path:

```sh
sudo dnf install podman-docker
sudo systemctl enable --now podman.socket
```

| Program | Support |
|---|---|
| Docker, also with Compose | Yes |
| Podman, containers of root | Yes, tested with Podman 5.8 on Rocky Linux 9 |
| Podman or Docker without root rights | No, each user has a separate socket that the agent does not see |
| containerd and CRI-O, for example with Kubernetes | No, their interface is different |

The CIS checks and the commands for a solution are for Docker. With Podman, some of them do not apply.

## Turn on the agents

1. Make a DNS name for the agents, for example `agents.example.org`.
2. Set up the [reverse proxy](reverse-proxy.md#agents) for this name.
3. Add these lines to `.env`:

   ```sh
   COMPOSE_PROFILES=agents
   AGENT_URL=https://agents.example.org
   ```

4. Start `docker compose up -d`.

## Add a server

```mermaid
sequenceDiagram
    actor Admin
    participant B as Bilgewatch
    participant S as New server

    Admin->>B: Hosts, "Add host"
    B-->>Admin: Command with a code, valid for 15 minutes and one time
    Admin->>S: Start the command
    S->>B: Load the agent and compare its checksum
    S->>S: Make a token and set up the service
    S->>B: Register with the code, the token and the first report
    B-->>Admin: The server waits for your decision
    Admin->>B: Check the address, "Accept"
    B->>B: Scan the server
    loop each hour
        S->>B: Report after a change, or after 5 hours without a change
    end
```

1. Open the page Hosts and use "Add host".
2. Start the command on the new server. The code does not show in the process list or in the log of sudo.
3. Check the name and the address on the page Hosts, then use "Accept".

The token comes from the new server. Bilgewatch stores only its hash. The token is valid only from the address with which the server registered. You can change this on the page Hosts, for example for a server with a dynamic address.

## What the agent sends

- The list of the installed packages, the missing updates and the package sources of apt.
- Programs without a package in `/usr/local`, `/opt`, `/usr/bin`, `/usr/sbin` and `/usr/games`: path, date and version.
- The services with a port: number, protocol, service of systemd, package, and if other computers can connect.
- Settings of SSH and the kernel that make an attack easier: name, value and file. It does not send the files of SSH, or the names of users and addresses in them.
- The services that need a restart after an update, with the names of the packages.
- The installed snaps with their version, and the lists of the programs and libraries in them.
- With Docker: the images with their package lists, the containers with their settings, and the volumes with name, date and size.
- The results of the checks for [signs of an attack](detection.md#signs-of-an-attack).
- The location and the rule of secrets, but not the secret text.

It does not send environment variables, files from images or image labels. [Security](security.md#data-from-other-servers) has the details.

If you install Docker later, the agent finds it without a change of the configuration.

## Commands on the server

```sh
/usr/local/sbin/bilgewatch-agent show              # Show what the agent sends
sudo systemctl start bilgewatch-agent              # Examine now, send only changes
journalctl -u bilgewatch-agent                     # Show the log
systemctl list-timers bilgewatch-agent.timer       # Show the next run
```

Start `show` with `sudo` to include the Docker data.

## Directories

To scan directories on the server, start `sudo systemctl edit bilgewatch-agent` and add them. Put a colon between two directories:

```ini
[Service]
Environment=BILGEWATCH_DIRS=/srv/app:/opt/tool
```

The user of the agent must have the right to read them. Directories in `/home` and `/root` do not work, because the service has no access to them.

## Update an agent

An agent does not update itself. The page Hosts shows one of two labels, and the command for the update:

| Label | Meaning |
|---|---|
| Update available | The agent works, but a newer agent finds more |
| Old agent | The format of its reports is too old for this version of Bilgewatch |

## Remove a server

1. Remove the agent on the server:

   ```sh
   sudo /usr/local/sbin/bilgewatch-agent uninstall
   ```

2. Delete the server on the page Hosts. This also deletes all its results.

To replace the token of a server, remove the server in this way and add it again. The earlier results are lost.

## Differences from the local server

- Bilgewatch looks for newer images only on Docker Hub, on registries with a saved login, and on registries that the local server also uses.
- Bilgewatch does not automatically scan newer versions of the images. You can start such a scan on the page Actions.
- Titles and advice of settings checks do not come from the reports of other servers. If only a different server reports such a rule, Bilgewatch shows its number, a link and the message of the server.
