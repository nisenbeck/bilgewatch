# Administration

## Users and roles

| Role | Rights |
|---|---|
| Admin | Everything |
| Read only | All pages except the users and the audit log. No changes and no scans |

An admin adds users in the settings, in the tab "Users". Bilgewatch shows a one-time link that is valid for 24 hours. Send it to the new user, who then sets their own password.

"Reset" makes a new link for a user. The old password, the second factor and all sessions end immediately. A change of the role has an effect with the next request.

To change your own password or your second factor, click your name at the bottom of the menu.

### Second factor

By default, each user needs a second factor (TOTP). They set it up after the first login. An admin can turn off this duty in the tab "Users", for example if an SSO in front of Bilgewatch already needs a second factor.

If a user loses their phone, an admin resets the account.

### Lost access

If no admin can sign in, use the same command as for the first setup. It makes the user or resets the password and the second factor, and it gives the user the role Admin:

```sh
docker compose exec bilgewatch bilgewatch admin anna
```

### Rules for the login

- A password needs a minimum of 15 characters. Known sequences such as `password` or `123456789` almost do not count.
- A session ends after 12 hours without a click, and at the latest after 7 days.
- After 20 wrong attempts from one address or 50 for one user name, the login is blocked for a maximum of 15 minutes. Open sessions continue.
- After 5 wrong codes in 15 minutes or 20 on one day, Bilgewatch accepts no more codes for this user. The dashboard shows this. The person who sent them knows the password. If it was not the user, reset the account.

## Audit log

The tab "Audit log" shows each login and each change with user, time and details. Expired exceptions are also there. Nobody can change it in the web interface. Bilgewatch deletes entries after one year.

The container log has the same lines and also the refused attempts:

```sh
docker compose logs bilgewatch | grep audit:
```

Entries of the commands `admin` and `restore` are only in the audit log, not in the container log.

## Backup

Bilgewatch writes a full copy of its database to the folder `backup/` each day. It keeps the last 14 days. An admin can also start a backup in the settings.

A backup contains findings, history, exceptions, settings and the audit log. It does not contain users and registry logins.

Only root can read the files. They are on the same computer as Bilgewatch, so copy them to a different computer, for example with your normal server backup.

## Restore

You can restore a backup only on the server, in the folder of `docker-compose.yml`. The first command shows the available backups:

```sh
docker compose exec bilgewatch bilgewatch restore
docker compose exec bilgewatch bilgewatch restore bilgewatch-20260102-030405.db.gz
```

Bilgewatch first makes a backup of the present state. Then it starts again and scans all targets.

- A backup of an earlier version works. A backup of a newer version does not.
- The audit log and the users stay as they are.
- The duty for the second factor is on after the restore.
- You must accept all other servers again on the page Hosts.

### Move to a different server

1. Install Bilgewatch on the new server and start it one time.
2. Copy the backup file into the folder `backup/` with `sudo`. Do not change its name.
3. Restore it as shown above.
4. Add the users and the registry logins again.

If the address of the agents stays the same, the agents continue to send reports to the new server after you accept them.

## Monitoring of Bilgewatch

The dashboard shows a problem if:

- scans fail, are late, or could not examine everything,
- a server sent no report for 12 hours, or its Docker does not answer,
- a server sent a report from a new address,
- a package source of a server does not answer,
- the vulnerability data is old,
- there is not sufficient disk space,
- a backup failed or is older than two days,
- somebody knows a password but not the second factor.

Bilgewatch sends no notifications. Look at the dashboard regularly.

`docker compose ps` shows the health of the services. Each service has a health check.

## Storage

With approximately 100 targets, the volume `data` uses approximately 8 GB. Most of it is vulnerability data. The scans stop if less than 1 GB of disk space is free.

| Data | Bilgewatch keeps it for |
|---|---|
| Resolved findings | 90 days |
| Scan history | 180 days |
| Images that are gone from the server with Bilgewatch | 30 days |
| Images that are gone from other servers, and all containers that are gone | 7 days |
| Audit log | 1 year |
| Backups | 14 days |
| Copy of the database before an update | 30 days |
