#!/bin/sh
# Bilgewatch agent for Debian and Ubuntu.
# It sends the list of installed packages to Bilgewatch one time each day. It opens no port and
# accepts no commands. It runs as a user without rights and reads only files that all users can read.
#
#   agent.sh show                  shows what the agent sends
#   agent.sh install <url> <code>  registers this server and starts the timer
#   agent.sh send                  sends the list (the timer does this)
#   agent.sh uninstall             removes the agent
set -eu
umask 077
LIB=/usr/local/lib/bilgewatch-agent
ETC=/etc/bilgewatch-agent
UNIT=/etc/systemd/system/bilgewatch-agent

die() { echo "bilgewatch-agent: $*" >&2; exit 1; }

files() {
	for f in etc/os-release etc/debian_version var/lib/dpkg/status; do
		if [ -r "/$f" ]; then echo "$f"; fi
	done
}

# post <path> <file with the secret headers>
post() {
	# shellcheck disable=SC2046 # The names have no spaces.
	tar -C / -chzf "$tmp/list.tgz" $(files)
	code=$(curl -sS --proto '=https' --max-time 300 --connect-timeout 20 --retry 3 --retry-delay 10 \
		-H "@$2" -H "X-Agent-Hostname: $(uname -n)" -H "X-Agent-Kernel: $(uname -r)" -H 'Content-Type: application/gzip' \
		--data-binary "@$tmp/list.tgz" -o "$tmp/answer" -w '%{http_code}' "$url/v1/$1") || die "no connection to $url"
	[ "$code" = 200 ] || die "$url answers with $code: $(head -c 300 "$tmp/answer" | tr -cd '[:print:]')"
}

check_url() {
	case $1 in https://*) ;; *) die "the address must start with https://" ;; esac
	case $1 in *[!A-Za-z0-9.:/_-]*) die "the address has a character that is not permitted" ;; esac
}

install_agent() {
	[ $# = 2 ] || die "use: agent.sh install <url> <code>"
	url=${1%/}
	check_url "$url"
	case $2 in '' | *[!A-Za-z0-9]*) die "the code is not valid" ;; esac
	[ "$(id -u)" = 0 ] || die "start the installation as root"
	[ -r /var/lib/dpkg/status ] || die "this is not a Debian or Ubuntu system"
	[ -d /run/systemd/system ] || die "systemd is necessary"
	command -v curl >/dev/null || die "curl is necessary: apt install curl"
	[ ! -e "$ETC" ] || die "the agent is already here. To install it again, start: sh $LIB/agent.sh uninstall"

	token=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
	[ ${#token} = 64 ] || die "there is no random data"
	echo "Authorization: Bearer $token" >"$tmp/auth"
	{ cat "$tmp/auth"; echo "X-Enroll-Code: $2"; } >"$tmp/enroll"
	post enroll "$tmp/enroll"

	mkdir -p "$ETC"
	cp "$tmp/auth" "$ETC/auth"
	mkdir -p "$LIB"
	cp "$0" "$LIB/agent.sh"
	chmod 755 "$LIB" "$LIB/agent.sh"
	cat >"$UNIT.service" <<-END
		[Unit]
		Description=Send the package list to Bilgewatch
		Wants=network-online.target
		After=network-online.target

		[Service]
		Type=oneshot
		ExecStart=/bin/sh $LIB/agent.sh send
		Environment=BILGEWATCH_URL=$url
		LoadCredential=auth:$ETC/auth
		TimeoutStartSec=20min
		DynamicUser=yes
		PrivateTmp=yes
		PrivateDevices=yes
		ProtectSystem=strict
		ProtectHome=yes
		ProtectProc=invisible
		ProtectClock=yes
		ProtectControlGroups=yes
		ProtectKernelLogs=yes
		ProtectKernelModules=yes
		ProtectKernelTunables=yes
		RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
		RestrictNamespaces=yes
		RestrictRealtime=yes
		RestrictSUIDSGID=yes
		LockPersonality=yes
		MemoryDenyWriteExecute=yes
		NoNewPrivileges=yes
		CapabilityBoundingSet=
		SystemCallArchitectures=native
		SystemCallFilter=@system-service
	END
	cat >"$UNIT.timer" <<-END
		[Unit]
		Description=Send the package list to Bilgewatch each day

		[Timer]
		OnCalendar=daily
		RandomizedDelaySec=2h
		Persistent=true

		[Install]
		WantedBy=timers.target
	END
	chmod 644 "$UNIT.service" "$UNIT.timer"
	systemctl daemon-reload
	systemctl enable --now --quiet bilgewatch-agent.timer
	echo "The server is registered. Now accept it in Bilgewatch on the page Hosts."
}

uninstall_agent() {
	[ "$(id -u)" = 0 ] || die "start this command as root"
	systemctl disable --now --quiet bilgewatch-agent.timer 2>/dev/null || true
	rm -f "$UNIT.service" "$UNIT.timer"
	systemctl daemon-reload
	rm -rf "$ETC" "$LIB"
	echo "The agent is removed. Also delete the host in Bilgewatch."
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
case ${1-} in
show)
	echo "Host name: $(uname -n)"
	echo "Kernel: $(uname -r)"
	files | while read -r f; do echo "File: /$f ($(wc -c <"/$f") bytes)"; done
	;;
install) shift; install_agent "$@" ;;
uninstall) uninstall_agent ;;
send)
	url=${BILGEWATCH_URL-}
	check_url "$url"
	post report "${CREDENTIALS_DIRECTORY:?start this with systemctl start bilgewatch-agent}/auth"
	;;
*) die "use: agent.sh show | install <url> <code> | send | uninstall" ;;
esac
