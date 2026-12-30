# Troubleshooting

Start with the state and the logs of the services:

```sh
docker compose ps
docker compose logs --tail 100 bilgewatch
docker compose logs --tail 100 local-agent
```

The dashboard also shows problems of Bilgewatch, often with a link to the cause.

## Web interface and login

| Problem | Cause and solution |
|---|---|
| Bilgewatch refuses the host name (status 421) | Add the host name to `ALLOWED_HOSTS` and start `docker compose up -d`. The proxy must send `Host` without a change |
| `localhost` stopped to work after a change of `ALLOWED_HOSTS` | Add `localhost` or `127.0.0.1` to the list |
| "This page needs HTTPS", and the button for the login is off | Open the page through the reverse proxy with `https://`. Without HTTPS, the login works only on `localhost` and `127.0.0.1` |
| The one-time link does not work | It is older than 24 hours, already used, or replaced by a newer link. If an SSO is in front, sign in there first, then open the link again |
| "There were too many wrong attempts" | Wait 15 minutes. If this occurs for all users at the same time, the proxy does not send `X-Forwarded-For` |
| The code of the second factor is never correct | Compare the clocks of the server and the phone. The codes depend on the time |
| No admin can sign in | [Make a new link on the server](administration.md#lost-access) |

## Start after an update

| Message in the log | Cause and solution |
|---|---|
| "a newer Bilgewatch used bilgewatch.db" | Use the newer version again, or [go back with the copy](installation.md#go-back-to-an-earlier-version) |
| "the copy of it failed" | Usually the disk is full. The database did not change. Make free space and start the container again |

## Scans

| Problem | Cause and solution |
|---|---|
| No results after the first start | The first download of the vulnerability data and the first list of all images need some time. The page Scans shows the progress |
| An image has no scan | Images without a container are not in the automatic scans. Change "Automatic scans include" in the settings, or start the scan yourself |
| "The registry does not have this image, or it needs a login" | Add a login in the settings, in the tab "Registries" |
| Too little disk space | Remove unused images. See the tab "Clean up" on the page Actions, or [use less disk space](configuration.md#less-disk-space) |
| A scan stops because of its memory | Increase `MEM_LIMIT`, or decrease `PARALLEL_SCANS` |
| The queue becomes empty too slowly | [Increase the number of scans at the same time](configuration.md#many-servers) |
| The host has an incomplete check | One of the mounts `/usr` or `/etc` is missing in `docker-compose.yml` |
| Bilgewatch shows fewer vulnerabilities than `trivy` | This is normal. See [How Bilgewatch counts](detection.md#how-bilgewatch-counts) |
| The host shows that the agent must not read `/snap` | [Turn on the mount for snaps](configuration.md#files-of-the-server) |
| A host shows that its SSH settings are not examined | The agent must not read a file in `/etc/ssh/sshd_config.d`. See [Settings of a server](detection.md#settings-of-a-server). For the server with Bilgewatch, `docker-proxy` needs the mount of `/etc` |
| The tab "Services" of a host shows "not examined" or an old list | For the server with Bilgewatch, use the current Compose file. It has the service `host-ports`. For a different server, update the agent. If this does not help, read the log of the agent |
| A host shows that Bilgewatch did not examine if services need a restart | For the server with Bilgewatch, use the current Compose file. It has the mount of `/run/systemd/units`. For a different server, update the agent |
| A finding stays after an update | Scan the target again. For an image, also create the container again with the new image |

## Missing updates

| Problem | Cause and solution |
|---|---|
| "Old lists" | The server does not load its package lists. See [Missing updates of a server](detection.md#missing-updates-of-a-server) |
| "No answer" at a package source | Start `sudo apt-get update` on the server and read the error |
| "Fix not in sources" | The package sources do not have the corrected version. See [What "fix" means](concepts.md#what-fix-means) |

## Agents

Read the log on the server first:

```sh
journalctl -u bilgewatch-agent -n 50
```

| Message | Cause and solution |
|---|---|
| "the code is not valid or too old" | A code is valid for 15 minutes and one time. Make a new one with "Add host" |
| "this host is not registered" | An admin deleted the host, or Bilgewatch lost its data. Remove the agent and add the server again |
| "this host has a new address" | Compare the address. If it is correct, permit it on the page Hosts |
| "nginx must send the address of the client" | The proxy does not set `X-Real-IP`. Use the [template](nginx/bilgewatch-agents.conf) |
| "wait 5 minutes before the next report" | Two runs were too close together. The next automatic run sends the report |
| Status 429 from nginx | The limit in the nginx template is too low for the number of servers behind one address. Increase `rate` or `burst` |
| Status 413 from the proxy | The proxy must accept uploads of 16 MB |
| "this Bilgewatch has a different version" | The agent is older than Bilgewatch. [Update the agent](agents.md#update-an-agent) |
| "the user or the group ... already exists" | Parts of an earlier installation are on the server. Remove them first |
| "this server has no dpkg and no Docker" | Without dpkg, the agent can examine only Docker. See [Distributions](agents.md#distributions) |
| "systemd 247 or newer is necessary" | The server is too old. See [Requirements](agents.md#requirements) |

If the page Hosts shows "Late report", the server sent nothing for more than 12 hours. Check the timer with `systemctl list-timers bilgewatch-agent.timer`.

## Report a problem

Open an [issue](https://github.com/nisenbeck/bilgewatch/issues) with the version from the menu, the steps and the relevant log lines. Remove host names, addresses and tokens first. Do not describe a security vulnerability of Bilgewatch in a public issue.
