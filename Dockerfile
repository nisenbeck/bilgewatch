# syntax=docker/dockerfile:1
ARG TRIVY_VERSION=0.77.0
ARG SYFT_VERSION=1.58.0
ARG GRYPE_VERSION=0.124.0

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go official_images.txt ./
COPY web ./web
RUN CGO_ENABLED=0 go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /bilgewatch .

FROM aquasec/trivy:${TRIVY_VERSION} AS trivy
FROM anchore/syft:v${SYFT_VERSION} AS syft
FROM anchore/grype:v${GRYPE_VERSION} AS grype

FROM alpine:3.24
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=build /bilgewatch /usr/local/bin/bilgewatch
ARG SYFT_VERSION
ENV HOME=/data SYFT_RELEASE=${SYFT_VERSION}
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["bilgewatch", "healthcheck"]
ENTRYPOINT ["bilgewatch"]
CMD ["serve"]
