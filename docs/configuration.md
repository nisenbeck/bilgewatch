# Configuration

There are two places for the configuration. The file `.env` has the values that the containers need at their start. The web interface has all other settings.

## Environment variables

Copy `.env.example` to `.env` and change the values. All values are optional. Then start `docker compose up -d` again.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8088` | Port of the web interface on 127.0.0.1 |
| `ALLOWED_HOSTS` | empty | Host names of the web interface, with commas between them. The link of the command `admin` uses the first one |
| `HOST_LABEL` | `docker-host` | Name of the server with Bilgewatch in the web interface |
| `TZ` | `Europe/Berlin` | Time zone for the schedule and the logs |
| `THREAT_FEEDS` | `on` | Downloads of threat data, support dates, the list of malicious packages, and the newest versions of the scanners. `off` stops all of them |
| `MEM_LIMIT` | `6g` | Maximum memory of Bilgewatch, and also of the local agent |
| `PARALLEL_SCANS` | empty | [Scans at the same time](#many-servers), from 1 to 16. Empty means 2, or 1 on a server with fewer than 4 processors |
| `COMPOSE_PROFILES` | empty | `agents` starts the service for other servers |
| `AGENT_URL` | empty | Public address of the service for other servers. It must start with `https://` |
| `AGENT_PORT` | `8089` | Port of the service for other servers on 127.0.0.1 |

If `ALLOWED_HOSTS` is empty, only `localhost` and `127.0.0.1` work. If it has a value, these two names work only if they are in the list.

`COMPOSE_PROFILES` and `AGENT_URL` belong together. See [Agents](agents.md).

Without the threat feeds, Bilgewatch does not know which CVEs attackers already use. It also finds no malicious packages. For the end of support, it then has only the information from Trivy about operating systems.

## Scan settings

Admins change these values in the settings, in the tab "Scans".

| Setting | Default | Notes |
|---|---|---|
| Scan all targets again | Each day at 03:00 | From each 6 hours to each week, or never |
| Automatic scans include | Only targets in use | "All targets" includes images without a container |
| Scan new and changed images immediately | On | |
| Programs without a package | On | Uses Syft and Grype. The Grype database needs approximately 4 GB |
| Secrets | On | Looks for keys and passwords in images and directories |
| Settings of images and files | On | Looks for wrong settings, for example in a Dockerfile |
| Signs of an attack | On | See [Detection](detection.md#signs-of-an-attack) |
| Look for newer images and versions | On | Asks the registry of each image one time each day |
| Scan the newer versions | On | Only for images that are in use and have no more support |

The vulnerability scan is always on.

## Many servers

Each scan mainly uses one processor. If the queue on the page Scans does not become empty before the next rescan, increase `PARALLEL_SCANS`. Use a maximum of the number of processors, and leave some of them for other programs.

Images from a registry are an exception. Bilgewatch must download and unpack them, so it scans only one of them at a time.

## Private registries

Add the logins in the settings, in the tab "Registries". Bilgewatch tests each login before it saves it. It uses the logins for scans, for tag suggestions and to look for newer images.

| Registry | Login |
|---|---|
| `ghcr.io` | GitHub user name and a personal access token (classic) with only the scope `read:packages`. If the organization uses SSO, authorize the token for it |
| `docker.io` | Docker Hub user name and a personal access token with the permission "Read-only" |
| `registry.gitlab.com` | A deploy token with only the scope `read_registry` |
| Other registries | A token that can only read, if the registry has such tokens |

Bilgewatch stores the logins without encryption in the volume `data`. Only root can read this file. The web interface does not show a saved password again.

To use the Docker logins of the server, activate the two parts for `DOCKER_CONFIG` in `docker-compose.yml`. The file `config.json` must contain the logins itself. A credential helper does not work in the container.

## Additional targets

### Registry images

Open the inventory and use "Add registry image". Bilgewatch reads the image directly from the registry. Docker does not store it.

### Directories

Mount each directory below `/scan` in the service `local-agent`. Each folder becomes a target:

```yaml
# docker-compose.override.yml
services:
  local-agent:
    volumes:
      - /srv/compose:/scan/compose:ro
      - /srv/projects/shop:/scan/shop:ro
```

The agent has no special rights. It cannot examine files that do not belong to root and that other users cannot read. It reads the directories again each day, and immediately when you start a scan.

For a directory on a different server, see [Agents](agents.md#directories).

### Files of the server

The local agent reads `/usr` and `/opt` to find programs that apt does not know. If you do not want this for `/opt`, remove its mount from the service `local-agent`. Do not remove `/usr`, because the check of the system files needs it. Without it, the host shows an incomplete check.

It also reads `/run/systemd/units`. This folder has only links with the names of the services, and their dates tell when each service started. Bilgewatch thus finds services that still use an old version after an update.

If the server uses snaps, for example with Ubuntu, add this mount. Do not add it if the folder `/snap` does not exist, because Docker then makes an empty one:

```yaml
# docker-compose.override.yml
services:
  local-agent:
    volumes:
      - /snap:/host/snap:ro,rslave
```

## Less disk space

The vulnerability databases use most of the space. The Grype database needs approximately 4 GB. If you do not need it, turn off "Programs without a package" and then delete the database:

```sh
docker compose exec bilgewatch rm -r /data/grype
```

Bilgewatch then finds no new vulnerabilities in programs such as PHP or Redis in the official images.
