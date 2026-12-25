# Reverse proxy

Bilgewatch does not encrypt its connections itself. A reverse proxy does this. The web interface and the agents have separate ports, and thus separate templates for nginx:

| Port | Purpose | Template |
|---|---|---|
| 8088 (`PORT`) | Web interface. Without a session, it shows only the login page | [bilgewatch.conf](nginx/bilgewatch.conf) |
| 8089 (`AGENT_PORT`) | Reports of the agents. Only with `COMPOSE_PROFILES=agents` | [bilgewatch-agents.conf](nginx/bilgewatch-agents.conf) |

With two ports, you can open the web interface only to some networks, and the agents continue to work. If all servers are in your own network, neither port must be open to the internet.

## Web interface

1. Put the host name into `.env` and start `docker compose up -d`:

   ```sh
   ALLOWED_HOSTS=bilgewatch.example.org
   ```

2. Copy [bilgewatch.conf](nginx/bilgewatch.conf) to the nginx configuration.
3. Change `server_name`, the certificate and the permitted networks in the lines `allow` and `deny`.
4. Test the configuration and load it:

   ```sh
   sudo nginx -t && sudo systemctl reload nginx
   ```

## Agents

Use a second host name and the template [bilgewatch-agents.conf](nginx/bilgewatch-agents.conf). The name must be the same as in `AGENT_URL`. Do not put an SSO in front of this address. Each agent has its own token.

New servers need no change in nginx, if you do not limit the addresses there.

## Other proxies

A different reverse proxy must obey these rules:

- It must send the header `Host` without a change. If not, Bilgewatch refuses the requests.
- For the web interface, it must set the address of the browser in `X-Forwarded-For`, or add it at the end. Bilgewatch uses this address to count wrong attempts. Without the header, all users share one limit.
- For the agents, it must set the address of the server in `X-Real-IP`. Without it, the service refuses all requests.
- It must overwrite these headers if a client sends them. If not, a client can use a false address.
- It must accept uploads of 16 MB from the agents.
- It must use HTTPS. The login works without HTTPS only on `localhost` and `127.0.0.1`.

Both ports are open only on 127.0.0.1. If the proxy is on a different computer, you must protect the connection to it, for example with a VPN. Passwords and tokens go through this connection as plain text.

## Additional SSO

You can put an SSO in front of the web interface, for example with `auth_request`. Bilgewatch does not use the user name of the SSO. Users thus sign in two times. If the SSO already needs a second factor, an admin can turn off the duty for it in the settings, in the tab "Users".

An SSO can lose the last part of a one-time link when it redirects the browser. Sign in to the SSO first, then open the link.

## Sub-path

A sub-path works with `location /bilgewatch/` and `proxy_pass http://127.0.0.1:8088/;`. Note these points:

- The limit for the login needs its own `location`.
- The link of the command `admin` does not contain the sub-path. Add it manually.
- Other applications on the same host name also get the session cookie.

For these reasons, a separate host name is better.
