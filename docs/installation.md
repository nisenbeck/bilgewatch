# Installation

## Requirements

- A server on amd64. On Debian and Ubuntu, Bilgewatch also examines the server itself. See [Other distributions](#other-distributions).
- Docker with the Compose plugin.
- Approximately 10 GB of free disk space. The vulnerability databases use most of it.
- Memory for the scans. By default, Bilgewatch and the local agent can each use a maximum of 6 GB. You can change this limit with [`MEM_LIMIT`](configuration.md#environment-variables).
- Outgoing HTTPS connections. [Security](security.md#outgoing-connections) has the list of the addresses.
- A reverse proxy with a TLS certificate, if you open the web interface from other computers.

## First start

1. Get the files and start the services:

   ```sh
   git clone https://github.com/nisenbeck/bilgewatch.git
   cd bilgewatch
   cp .env.example .env      # optional
   docker compose pull
   docker compose up -d
   ```

2. Make the first admin. Replace `anna` with your user name:

   ```sh
   docker compose exec bilgewatch bilgewatch admin anna
   ```

3. The command shows a link. If it starts with `http://127.0.0.1`, it works only in a browser on the server itself. If the server has no browser, first open an SSH tunnel on your computer, and keep it open. If you changed `PORT`, use your number instead of 8088:

   ```sh
   ssh -L 8088:127.0.0.1:8088 user@server.example.org
   ```

   Then open the link in the browser of your computer, and set a password with a minimum of 15 characters. The link is valid for 24 hours and only one time.

4. Set up the second factor with an authenticator app or a password manager. Bilgewatch shows no data before this step.

There is no web page for the first setup. For this reason, no other person can make the first account before you.

If the image is private in your registry, first sign in with `docker login ghcr.io`. Use a personal access token (classic) with only the scope `read:packages`.

To build the image yourself, use `docker compose up -d --build`.

## Access

The web interface is at <http://127.0.0.1:8088> on the server. The port is not open to the network.

For permanent access, set up a [reverse proxy with HTTPS](reverse-proxy.md). For a first look, the SSH tunnel from [First start](#first-start) is sufficient. If `ALLOWED_HOSTS` has a value, it must also contain `127.0.0.1` for the tunnel.

## What happens after the start

1. Bilgewatch loads the vulnerability data.
2. The local agent reads all images. It starts with the images that have a container.
3. Bilgewatch scans the images in use, the directories and the host. The results come in one after the other.

By default, Bilgewatch does not scan images without a container. To include them, open the tab "Scans" in the settings and set "Automatic scans include" to "All targets".

## Other distributions

On a server without dpkg, Bilgewatch examines only the images, the containers and the directories. The page Hosts shows the label "Host not examined".

Before the first start, remove the mounts below `/host` from the service `local-agent` in `docker-compose.yml`. Keep only `/etc/os-release`. If you do not do this, Docker makes empty folders on the server for the paths that do not exist.

## Next steps

- [Add other servers](agents.md).
- [Add private registries, directories and registry images](configuration.md).
- Make sure that the server [loads its package lists each day](detection.md#missing-updates-of-a-server).
- Rate each server on the page Hosts. The rating changes the severity of its issues.
- Copy the folder `backup/` to a different computer. [Administration](administration.md#backup) explains the backups.
- Make a second admin, or store the secret of your second factor in a safe place.

## Update

```sh
git pull
docker compose pull
docker compose up -d
```

`git pull` gets changes of `docker-compose.yml` and of the nginx templates. If you changed `docker-compose.yml`, put your changes into `docker-compose.override.yml`. Git ignores this file.

The branch `main` can be newer than the newest release. To use exactly the files of a release, start `git fetch --tags` and then, for example, `git checkout v1.0.0`.

An update keeps all data. If a new version changes the database, it first makes a copy of it. If the change fails, Bilgewatch does not start, and the database stays as it was.

Read the [release notes](https://github.com/nisenbeck/bilgewatch/releases) before an update. The menu shows the installed version at the bottom.

| Image tag | Contents |
|---|---|
| `1` | The newest release of the first series. This is the default in `docker-compose.yml` |
| `1.2`, `1.2.3` | The newest release of 1.2, or exactly this version |
| `latest` | The release that was built last |
| `edge` | The state of the branch `main`, built after each push and each Monday |

The first number increases when an update needs manual work. The tag `1` does not get such a release. You must change the number in `docker-compose.yml`.

The agents on other servers do not update themselves. See [Update an agent](agents.md#update-an-agent).

### Go back to an earlier version

Set the earlier version in `docker-compose.override.yml` for all services, for example `image: ghcr.io/nisenbeck/bilgewatch:1.1.0`, and start `docker compose up -d`.

If you updated agents before, they are newer than Bilgewatch. Usually they continue to work. If a host sends no reports then, install its agent again with the command from the page Hosts.

If Bilgewatch does not start, look at the log. The message "a newer Bilgewatch used bilgewatch.db" shows that the newer version changed the database. It also has the name of the copy from the time before the update. Put the copy back. All data since the update is lost:

```sh
docker compose stop bilgewatch
docker compose run --rm --entrypoint sh bilgewatch -c 'cd /data && mv bilgewatch.db.schema-10 restore.db'
docker compose up -d
```

At the start, Bilgewatch replaces the database with the file `restore.db`. If the message shows `users.db`, use this command in the second line:

```sh
docker compose run --rm --entrypoint sh bilgewatch -c \
  'cd /data && mv users.db.schema-1 users.db && rm -f users.db-wal users.db-shm'
```

Version 1.0.0 has a different message: "the database has the version 11, but this program needs 10". Bilgewatch deletes the copies after 30 days.

## Removal

First [remove the agents](agents.md#remove-a-server) on the other servers. Then stop the services on the server with Bilgewatch:

```sh
docker compose --profile agents down
```

This command keeps the data. To delete all data in the volumes too, add `--volumes`. You cannot undo this. The folder `backup/` stays.
