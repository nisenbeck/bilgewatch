#!/bin/sh
# Runs the interface tests with Docker. Go, Python and a browser are not necessary.
# For a different browser, set UI_BROWSER to firefox or webkit.
set -e
cd "$(dirname "$0")/.."
playwright=$(sed -n 's/^playwright==//p' ui/requirements.txt)
go=$(sed -n 's/^FROM \(golang:[^ ]*\) .*/\1/p' Dockerfile)
user="$(id -u):$(id -g)"
docker run --rm -u "$user" -e HOME=/tmp -e CGO_ENABLED=0 -v "$PWD:/src" -w /src "$go" go test -c -o ui/server.test ./internal/server
docker run --rm -u "$user" -e HOME=/tmp -e UI_BROWSER="${UI_BROWSER:-chromium}" --ipc=host -v "$PWD/ui:/ui" -w /ui "mcr.microsoft.com/playwright/python:v$playwright-noble" \
	sh -c 'pip install -q --user --break-system-packages --no-warn-script-location -r requirements.txt && python3 -m pytest -p no:cacheprovider "$@"' sh "$@"
