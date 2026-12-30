# Security

Bilgewatch knows the weak points of all your servers. Protect it like an administration system. This document describes its design, the remaining risks and your part.

## Recommendations

- Open the web interface only to the networks that need it. The nginx template has `allow` and `deny` for this.
- Keep the second factor on for all users.
- Use registry tokens that can only read.
- Copy the backups to a different computer.
- Install new releases soon. They contain new versions of the scanners.
- Do not put passwords into build commands or into files that all users of a server can read.

## Separation of the services

| Service | Has access to | Has no access to |
|---|---|---|
| `docker-proxy` | Docker socket, `/etc` of the server | Network |
| `host-ports` | Network of the server, names of its control groups | Docker, files of the server, database, reports |
| `local-agent` | Docker proxy, list of the open ports, package data, `/usr`, `/opt`, names and start times of the services, internet | Docker socket, database, registry logins |
| `bilgewatch` | Database, registry logins, internet | Docker, files of the server, write access to the backups |
| `agents` | Its folder for reports, hashes of the tokens | Database, Docker, network of Bilgewatch |
| `backup` | Folder `backup/` | Network |

All containers have a read-only file system, memory limits and no capabilities. Only `backup` has one capability, because it must write to a folder of a different user.

### Docker socket

Access to the Docker socket is equal to root rights on the host. Only `docker-proxy` has it. This service has no network and permits only read queries.

The proxy removes environment variables, commands and labels from the container data. Only the project, the service and the directory of Compose stay. For volumes, it gives the name, the date and the size. For new programs in containers, it gives the path and the size.

The proxy also looks for backdoors in `/etc`. It does this instead of the agent, because `/etc` has password hashes and private keys. It gives only the names and paths of its results.

The proxy also reads the settings of the SSH server in `/etc/ssh`. It gives only the name, the value and the file of each setting that is not good, and the names of files that it could not read. It does not give the text of a file, users, addresses or keys.

### Open ports of the server

Only a program in the network of the server can see its ports. For this reason, `host-ports` uses the network of the server. This service has no other task, no capabilities and no data of Bilgewatch. It opens no port. It asks the kernel for the ports and gives only the number, the protocol, the service of systemd, and if other computers can connect. The local agent gets this list through a socket in a volume. An attacker in `host-ports` could connect to the local services of the server. But `host-ports` reads no data from strangers, except the names of the services.

To turn this check off, remove the service from the Compose file. The host then shows that its services are not examined. If there is a list from an earlier check, the host continues to show it with its age, and its issues stay.

### Scanners

The scanners read files from strangers. If a prepared file uses a vulnerability in a scanner, the damage depends on the place:

| Place | An attacker gets | An attacker does not get |
|---|---|---|
| Local agent | Local images, mounted directories, files in `/usr` and `/opt`, internet | Database, registry logins, write access to the server |
| Bilgewatch, for registry images and candidates | Database, users, registry logins, internet | Docker, files of the server |
| Agent on a different server | Images, files that all users can read, internet. It can send false reports for this server | Write access to the server |

Bilgewatch can scan several targets at the same time. These scans share one container and its memory limit. Thus a prepared image can stop other scans that run at the same time, or change their results. With `PARALLEL_SCANS=1`, only one scan runs at a time.

The local agent runs as root without capabilities. For this reason, it can read files in `/usr`, `/opt` and, if you turn it on, `/snap` that belong to root. If you store passwords or keys in `/opt`, remove this mount.

## Web interface

- Without a session, the server gives only the login page and its files.
- There is no page for the first setup. A command on the server makes the first admin.
- Bilgewatch refuses unknown host names, and requests that a different website starts.
- Passwords are stored as Argon2id hashes. Sessions and one-time codes are stored only as hashes.
- The secrets of the second factor are stored as plain text, because Bilgewatch calculates the codes with them. They are not in the backups.
- Each code of the second factor is valid only one time.

[Administration](administration.md#rules-for-the-login) has the limits for wrong attempts. Two limits have a known weak point:

- Programs on the server with Bilgewatch can send a false address in `X-Forwarded-For`. They can thus get around the limit for each address, but not the limit for each user name.
- A stranger can block the login of a user with many wrong attempts. To prevent this, limit the web interface to your own networks.

## Data from other servers

Bilgewatch does not trust the agents:

- The service `agents` has no database and no network connection to Bilgewatch. It checks the reports and stores them as files. Bilgewatch checks these files again.
- Each server has its own token. Bilgewatch stores only the hash. The token is valid only from one address, if you do not change this.
- Bilgewatch refuses reports with too many entries.
- A server can change only its own results. It cannot change findings of other servers, texts of Bilgewatch or exceptions.

These risks stay:

- An attacker on a monitored server can hide vulnerabilities of this server, or send false data for it. Use commands that Bilgewatch shows for a server only on this server.
- An attacker in the service `agents` can send false reports for all other servers. The server with Bilgewatch is not affected.
- Programs on the server with Bilgewatch can send a false address in `X-Real-IP`.
- A token does not expire.

### Agent on the server

The agent runs as its own user without special rights. A second service has the Docker socket. It runs as root, but has no network and no capabilities, and permits only read queries.

The agent can use the netlink sockets of the kernel, because it needs the list of the open ports. Without special rights, it can only read there.

The agent sends build commands of images without the values of variables and build arguments. It also hides known forms of passwords. This is not a guarantee.

The installation command runs as root on the new server. It compares the checksum of the agent. A person who controls Bilgewatch could show a changed command there. Existing agents load only files with the checksums that are built into them.

### Exceptions

An exception for a package on all targets also applies to targets that come later. It hides new vulnerabilities until they are of the type "Act now". This type needs the data about known attacks and attack probabilities. If you turn off this data, or if it is old, such a vulnerability stays hidden until the exception ends.

## Stored data

| Data | Protection |
|---|---|
| Registry logins | Plain text in the volume `data`, only root can read them |
| Users, password hashes, secrets of the second factor | Separate file in the volume `data`, only root can read it |
| Backups | Only root can read them. They have no users and no registry logins |
| Copies of the databases before an update | In the volume `data`, only root can read them. Bilgewatch deletes them after 30 days |

Only `backup` can write to the backup folder. An attacker in Bilgewatch cannot change or directly delete a backup. But many worthless new backups can replace all good ones in 14 days. Only a copy on a different computer prevents this.

## Outgoing connections

| Address | Purpose |
|---|---|
| mirror.gcr.io, ghcr.io | Trivy databases and rules. The agents also load the Java database and the rules from there |
| grype.anchore.io | Grype database |
| cisa.gov, raw.githubusercontent.com | List of exploited CVEs, and its official copy if the first address refuses the server |
| epss.empiricalsecurity.com | Attack probability of CVEs |
| endoflife.date | End of support |
| osv-vulnerabilities.storage.googleapis.com | List of malicious packages |
| api.github.com | Newest versions of Trivy, Syft and Grype, only for information |
| Registries of your images | Newer images and versions, scans of registry images and candidates |
| hub.docker.com | State of repositories on Docker Hub |
| Maven Central | Possible during scans of Java archives and `pom.xml` |

Bilgewatch sends no telemetry. Registries see the names of the images that Bilgewatch asks for. Bilgewatch does not send the names of images that you built yourself to Docker Hub. It finds such images from their properties, so this is not a guarantee. You can turn off the search for newer images in the settings.

The comparison with vulnerability data and malicious packages runs locally.
