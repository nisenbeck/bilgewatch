# syntax=docker/dockerfile:1

# Dependabot updates the versions in the FROM lines.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go agent.sh official_images.txt ./
COPY web ./web
RUN CGO_ENABLED=0 go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /bilgewatch .

FROM aquasec/trivy:0.77.0 AS trivy
FROM anchore/syft:v1.58.0 AS syft
FROM anchore/grype:v0.124.0 AS grype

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
