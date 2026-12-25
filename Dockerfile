# syntax=docker/dockerfile:1

# Dependabot updates the versions and the checksums in the FROM lines. A tag can change, but a checksum cannot.
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 AS syft
FROM anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77 AS grype

FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
COPY internal ./internal
COPY web ./web
COPY --from=trivy /usr/local/bin/trivy /tools/trivy
COPY --from=syft /syft /tools/syft
ARG VERSION=dev
# The agent is this same program. It only starts a Trivy and a Syft with these hashes.
RUN CGO_ENABLED=0 go test ./... && \
    hash() { sha256sum "/tools/$1" | cut -d" " -f1; } && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X bilgewatch/internal/server.Version=$VERSION -X bilgewatch/internal/agent.TrivyHash=$(hash trivy) -X bilgewatch/internal/agent.SyftHash=$(hash syft)" -o /bilgewatch .
# The licenses of the Go modules must be a part of the image.
COPY LICENSE NOTICE /licenses/
RUN go list -deps -f '{{with .Module}}{{.Path}} {{.Dir}}{{end}}' . | sort -u | while read -r name dir; do \
        [ "$name" = bilgewatch ] || { mkdir -p "/licenses/$name" && cp "$dir"/LICENSE* "/licenses/$name/"; } || exit 1; done && \
    mkdir /licenses/go && cp "$(go env GOROOT)/LICENSE" /licenses/go/

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=build /bilgewatch /usr/local/bin/bilgewatch
COPY --from=build /licenses /usr/share/licenses/bilgewatch
ENV HOME=/data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["bilgewatch", "healthcheck"]
ENTRYPOINT ["bilgewatch"]
CMD ["serve"]
