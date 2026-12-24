# syntax=docker/dockerfile:1

# Dependabot updates the versions in the FROM lines.
FROM aquasec/trivy:0.77.0 AS trivy
FROM anchore/syft:v1.58.0 AS syft
FROM anchore/grype:v0.124.0 AS grype

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go official_images.txt ./
COPY web ./web
COPY --from=trivy /usr/local/bin/trivy /tools/trivy
COPY --from=syft /syft /tools/syft
# The agent is this same program. It only starts a Trivy and a Syft with these hashes.
RUN CGO_ENABLED=0 go test ./... && \
    hash() { sha256sum "/tools/$1" | cut -d" " -f1; } && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.trivyHash=$(hash trivy) -X main.syftHash=$(hash syft)" -o /bilgewatch .

FROM alpine:3.25
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=build /bilgewatch /usr/local/bin/bilgewatch
ENV HOME=/data
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["bilgewatch", "healthcheck"]
ENTRYPOINT ["bilgewatch"]
CMD ["serve"]
