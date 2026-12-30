# Detection

This document describes what Bilgewatch finds, how it counts, and where its limits are.

## Vulnerabilities

| Source | What it finds |
|---|---|
| Trivy | Packages of the operating system, and libraries of languages such as Node.js, Python, PHP, Ruby, Java, Go and Rust |
| Syft and Grype | Programs without a package, for example PHP, Node.js, Redis or nginx |
| Grype | Packages from the package sources of their makers: nginx, Apache and PHP of Sury (also the PPA of Ondřej Surý), MySQL, MariaDB, PostgreSQL, Redis, MongoDB, Elasticsearch, Kibana, Docker, containerd, Node.js, Grafana, GitLab, Jenkins, Kubernetes (`kubelet`) |
| Grype | The same for HAProxy, RabbitMQ, Zabbix (server), Icinga, Vault, Consul and Caddy, but only on hosts |

The data of a distribution does not apply to packages from other makers. Bilgewatch compares the packages in the last two lines with the general CVE data instead. It does the same for the main program in Docker Hardened Images. For this, "Programs without a package" must be on in the settings.

Nobody examines packages from other makers that are not in this list. If Bilgewatch finds such a package on a host, it shows it in the overview of the target.

Some makers correct old versions without a new version number. For example, Sury adds security corrections to versions of PHP that have no support from the PHP project. The general CVE data does not know these corrections, so Bilgewatch can show too many vulnerabilities for them. The changelog of the package tells what is corrected.

### Ubuntu after the end of support

Canonical supports an LTS release for five years. After that, corrections are only in Ubuntu Pro, and only the data for Ubuntu Pro has the new vulnerabilities. For such a host, Bilgewatch uses this data.

| Host | Result |
|---|---|
| With Ubuntu Pro | The vulnerabilities and the fixes that `apt-get` can install. The release does not show as end of life. |
| Without Ubuntu Pro | The same vulnerabilities. The fixes show as "only with Ubuntu Pro", and the release shows as end of life. |

Bilgewatch identifies Ubuntu Pro from the package sources of the host. For an image with such a release, there is no vulnerability data for the system packages. The scan then shows as incomplete.

### How Bilgewatch counts

- One CVE in one source package of one target is one finding. The command `trivy` counts each binary package and thus shows more.
- If two tags have the same image, each tag is a target.
- "New" findings came after the first scan of a target.
- Kernel CVEs show only for the running kernel of a host. On Debian, there can be some hundred without a fix. In images, they come from header packages, and Bilgewatch omits them. The overview of the target shows their number.

[Concepts](concepts.md#what-fix-means) explains the labels for a fix.

## Missing updates of a server

The agent compares the package lists of apt with the installed packages. It does not start `apt-get`, does not load the lists and installs nothing. The result is thus only as current as the lists on the server.

Debian does not load the lists automatically without `unattended-upgrades` or this setting:

```sh
echo 'APT::Periodic::Update-Package-Lists "1";' | sudo tee /etc/apt/apt.conf.d/02periodic
```

With it, the existing timer `apt-daily` loads the lists one time each day. It does not install updates.

| Label | Meaning |
|---|---|
| Security | The update comes from a security source of the distribution |
| On hold | `apt-mark hold` or a rule in `/etc/apt/preferences.d` prevents the update. It does not count as missing |
| Old lists | The lists are older than three days, or the distribution signed them more than seven days ago |
| No answer | The package source gave no answer for more than one day, but apt tried it later |
| Too old | The package source answers, but its provider does not update it anymore |
| Restart needed | A newer kernel is installed, but the old one still runs |

**Packages without a source** are in no package source of the server. Usually they are from an older release, or somebody installed them from a `.deb` file. No update corrects their vulnerabilities. `apt-get autoremove --purge` removes packages that nothing needs. Read its list before you confirm.

**Programs without a package** are programs that apt does not update. Bilgewatch looks in `/usr/local`, `/opt`, `/usr/bin`, `/usr/sbin` and `/usr/games`. Examine an unknown program in the last three folders, because only apt should put programs there. If the scanners know the version of a program or library in `/usr/local` or `/opt`, the folder is also a target with its own findings. This works for Go, for Rust with embedded version data, for common language libraries, and for known programs such as nginx or Redis. All other programs are only in the list. Scripts are not in the list.

**Snaps** are also in this list, with their version. Bilgewatch looks for vulnerabilities in their programs and libraries in the same way. A snap can also contain Ubuntu packages. Bilgewatch does not examine these, because the snap does not have sufficient data about them. On the server with Bilgewatch, [turn on the mount for snaps](configuration.md#files-of-the-server) first.

Some limits apply here:

- The local agent does not see rules in the file `/etc/apt/preferences`. It sees only the folder `preferences.d`.
- Bilgewatch does not know package sources that never gave an answer.
- Ubuntu gives some updates to a part of the computers first. They show after they are available to all.

## Services of a server

The agent asks the kernel which programs wait for connections. It finds the service of systemd and the package of each program. The page of a host shows them in the tab "Services". If this check stops, the last list and its issues stay, and the tab shows the age of the list.

If a package has an open port and a dangerous vulnerability, Bilgewatch shows an [issue](user-guide.md#issues). The vulnerability must be in the same source package as the service, and an attacker must be able to use it through the network.

Some limits apply here:

- Bilgewatch does not know the rules of a firewall. "Open to network" means that the service accepts connections on an address that is not only for the server itself.
- A vulnerability in a library, for example OpenSSL, does not count for the services that use the library.
- For programs without a service of systemd, for example in the session of a user, only the port shows.
- UDP ports from 32768 are not in the list, because programs use them for a short time to ask other computers.
- The ports of containers are on the pages of the containers. The list has only the ports of containers that use the network of the server.
- The server must use version 2 of the control groups. This is the standard in all supported versions of Debian and Ubuntu.

## Containers

Bilgewatch examines the settings of all containers:

| Rule | Finding |
|---|---|
| CTR-001 | The container is privileged |
| CTR-002 | The socket of Docker, containerd or Podman is in the container |
| CTR-003 | A sensitive directory of the host is in the container |
| CTR-004 | The container shares a namespace with the host |
| CTR-005 | The container has dangerous capabilities |
| CTR-006 | A port is open to the network |
| CTR-007 | Seccomp or AppArmor is off |

Two services of Bilgewatch also show here. `docker-proxy` needs the Docker socket and reads `/etc`, and `local-agent` reads `/usr`. If you accept this, add an exception for each of these containers.

The page Benchmark examines 24 more controls with the numbers of the CIS Docker Benchmark 1.6.0. The texts and severities are from Bilgewatch. The page does not examine Docker itself or the host, and it does not replace a certification.

## Settings of a server

These checks look for settings of a Debian or Ubuntu server that make an attack easier. The findings have the type "Server setting":

| Rule | Check | Severity |
|---|---|---|
| HST-001 | SSH permits a login with a password, also through PAM | Medium |
| HST-002 | Root can log in through SSH with a password. A login of root with a key is not a finding | High |
| HST-003 | SSH permits users with an empty password | High |
| HST-004 | A protection of the kernel is off: `fs.protected_hardlinks`, `fs.protected_symlinks`, `kernel.kptr_restrict`, `kernel.randomize_va_space` or `kernel.unprivileged_bpf_disabled` | Low |
| HST-005 | Other computers can connect to the usual port of a database: 1433, 3306, 5432, 6379, 9200, 11211 or 27017 | High |
| HST-006 | Other computers can connect to the Docker API without encryption on port 2375 | Critical |
| HST-007 | A service started before the last update of its program or of a library, so it still uses the old version | Medium |

A setting of SSH that is only for some users or addresses, from a line with `Match`, has the severity Low. A second user with the ID 0 is a [sign of an attack](#signs-of-an-attack).

If SSH permits passwords, has an open port, and you [rated the host](user-guide.md#rate-a-host) as open to the internet, Bilgewatch shows an issue. HST-005 and HST-006 always give an issue.

Some limits apply here:

- The agent has no special rights. Some cloud providers write settings of SSH into a file that only root can read, for example `50-cloud-init.conf`. The host then shows that its SSH settings are not examined. This does not occur if an earlier file, for example `00-hardening.conf`, turns off `PasswordAuthentication` and `KbdInteractiveAuthentication`. On the server with Bilgewatch, `docker-proxy` can read these files.
- Bilgewatch reads the files, not the SSH server that runs. It does not see options of the command line, or a change that the server did not load yet.
- It does not examine which users can log in, and it cannot see if PAM asks for a second factor.
- For HST-007, it compares the start of the service with the time of the update. It does not see parts that a program loads later, for example the modules of nginx or PAM, or the packages of a Python program. It also reports a service if somebody installed the same version again.
- It does not examine the sessions of users, snaps, or programs in containers. If it does not find the program of a service, for example because a shell script starts it, the host shows the name of the service. A finding that is already open for this service stays open until the service starts again or Bilgewatch can examine it. The local agent does not see services that are only in `/etc/systemd/system`.
- It knows a database only from its port. It does not find a database on a different port.
- It does not know the rules of a firewall, and it does not examine automatic updates. If a firewall closes a port, add an exception for this port.

## Secrets and settings

Trivy looks for keys, tokens and passwords in images and directories, and for wrong settings, for example in a Dockerfile. This occurs on the server that has the image. For other servers, Bilgewatch gets only the location and the rule, not the secret.

## Signs of an attack

Vulnerabilities show where somebody could break in. These checks look for traces that it already occurred:

| Rule | Check | Severity | Interval |
|---|---|---|---|
| MAL | A package is in the [list of malicious packages](https://github.com/ossf/malicious-packages) of the OpenSSF | Critical | Each scan, with new reports each hour |
| IOC-001 | A program in a running container is not from its image | Medium, or High for suspicious locations | Approximately each hour |
| IOC-002 | A system file is different from its Debian or Ubuntu package | High | Each day, and each hour after a difference |
| IOC-003 | `/etc/ld.so.preload` loads a library into all programs | High | Approximately each hour |
| IOC-004 | A second user has the ID 0 | High | Approximately each hour |
| IOC-005 | A program in `/usr` or `/opt` with the SUID bit of root or with strong capabilities has no package | High | Approximately each hour |
| IOC-006 | A systemd service or a system cron job starts a program from a temporary folder (`/tmp`, `/var/tmp`, `/dev/shm`), a hidden folder, `/home` or `/root` | High, or Medium for `/home` and `/root` | Approximately each hour |
| IOC-007 | A shell, an interpreter or a similar tool has the SUID bit of root or strong capabilities, also if it is from a package | High | Approximately each hour |

For IOC-001, suspicious means that the file is in a temporary folder, is hidden, or replaces a program of the image.

The comparison with malicious packages runs locally. The names of your packages do not leave the server. The first download has approximately 270 MB. `THREAT_FEEDS=off` stops this check.

An enabled service and its link in a folder such as `multi-user.target.wants` are one finding.

A finding is not proof. A container that installs software at its start causes IOC-001. A program that you replaced manually causes IOC-002. Your own scripts in `/root` cause IOC-006. For known files, add an exception, if possible only for this one file.

If you think that an attack occurred, do not delete the files. They are evidence.

## Limits

Bilgewatch is not an EDR system:

- It sees files, with a delay of up to one day. It sees open ports, but not processes, network connections or attacks that stay in the memory.
- In containers, it does not see volumes, tmpfs or scripts without the right to execute, for example PHP web shells.
- On servers, it does not see SSH keys, personal crontabs, programs in `/home` and `/root`, or scripts without a package.
- An attacker with root rights can change the checksums or the agent itself.
- It does not know if a program really uses a vulnerable package.
- It does not examine programs whose version the scanners cannot read.
- On servers without dpkg, it examines only Docker and directories, not the server itself. See [Distributions](agents.md#distributions).
