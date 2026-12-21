# syntax=docker/dockerfile:1
# NOTE: this Dockerfile has not been built in the project's development
# sandbox (no Docker daemon was available there). See docs/ROADMAP.md.
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/blade-server ./cmd/blade-server \
 && mkdir -p /out/data && chown 65532:65532 /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/blade-server /blade-server
COPY --from=build --chown=65532:65532 /out/data /data
ENV BLADE_DATA_DIR=/data BLADE_LISTEN=:8443
VOLUME ["/data"]
EXPOSE 8443
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=6s --start-period=10s CMD ["/blade-server", "healthcheck"]
ENTRYPOINT ["/blade-server"]
CMD ["serve"]
