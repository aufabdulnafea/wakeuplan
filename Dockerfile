# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ui.html ./
COPY static ./static
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/wakeuplan . && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/wakeuplan /wakeuplan
COPY --from=build --chown=65532:65532 /out/data /data
USER nonroot
EXPOSE 8080
HEALTHCHECK CMD ["/wakeuplan", "-healthcheck", "http://127.0.0.1:8080/healthz"]
ENTRYPOINT ["/wakeuplan"]
CMD ["-data", "/data/wakeuplan.json"]
