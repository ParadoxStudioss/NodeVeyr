FROM --platform=linux/amd64 node:24.24.0-bookworm-slim@sha256:987aaf3d2df4ec9686fff519d7a4f88b30843b1eed8576c14a045db49fcced96 AS nui-build
WORKDIR /src
ENV SOURCE_DATE_EPOCH=0 TZ=UTC LC_ALL=C
COPY go.mod package.json package-lock.json tsconfig.json ./
COPY images/runtime/Dockerfile images/runtime/Dockerfile
COPY apps ./apps
COPY packages ./packages
COPY release ./release
COPY branding ./branding
COPY game ./game
RUN npm ci --ignore-scripts --no-audit && node release/build-nui.mjs /result/nui

FROM --platform=linux/amd64 golang:1.26.12-bookworm@sha256:e3f6547f673c938b5f12db74f18a76c619f4c424cdd2939a56fd8b49d18e169c AS core
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOOS=linux GOARCH=amd64
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY game ./game
COPY --from=nui-build /result/nui/app.js ./game/nodeveyr_admin/ui/app.js
RUN go build -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid= -o /result/nodeveyr ./cmd/nodeveyr
RUN cp "$(go list -m -f '{{.Dir}}' github.com/ulikunitz/xz)/LICENSE" /result/xz-LICENSE

FROM nui-build AS build
RUN npm run build
COPY --from=core /result/nodeveyr /result/nodeveyr
COPY --from=core /usr/local/go/LICENSE /result/go-LICENSE
COPY --from=core /result/xz-LICENSE /result/xz-LICENSE
RUN node release/package.mjs /result/nodeveyr /payload /result/go-LICENSE /result/xz-LICENSE

FROM scratch AS payload
COPY --from=build /payload/ /

FROM --platform=linux/amd64 node:24.24.0-bookworm-slim@sha256:987aaf3d2df4ec9686fff519d7a4f88b30843b1eed8576c14a045db49fcced96 AS runtime
WORKDIR /opt/nodeveyr
COPY --from=build /payload/tree/ .
COPY --from=core /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN install -d -o 1000 -g 1000 -m 0700 /var/lib/nodeveyr
ENV NODE_ENV=production NODEVEYR_DATA=/var/lib/nodeveyr TZ=UTC
USER 1000:1000
STOPSIGNAL SIGTERM
ENTRYPOINT ["/opt/nodeveyr/nodeveyr"]
CMD ["serve"]

# Provider image: build with an independently obtained public TUF trust root.
# The named "trust" build context must contain root.json only; private keys
# must never enter a build context. Pass its independently recorded digest.
FROM runtime AS provider
USER root
ARG NODEVEYR_TRUST_SHA256
COPY --from=trust /root.json /opt/nodeveyr-trust/root.json
RUN test "${#NODEVEYR_TRUST_SHA256}" = 64 && \
    printf '%s  %s\n' "$NODEVEYR_TRUST_SHA256" /opt/nodeveyr-trust/root.json | sha256sum -c - && \
    printf '%s\n' "$NODEVEYR_TRUST_SHA256" > /opt/nodeveyr-trust/root.sha256 && \
    chmod 0444 /opt/nodeveyr-trust/root.json /opt/nodeveyr-trust/root.sha256 && \
    chmod 0555 /opt/nodeveyr-trust && \
    groupmod -n container node && usermod -l container -d /home/container node && \
    install -d -o 1000 -g 1000 -m 0755 /home/container
WORKDIR /home/container
ENV HOME=/home/container USER=container NODEVEYR_DATA=/home/container/nodeveyr
USER 1000:1000
# Wings may override UID; runtime discovers actual UID. No eval of STARTUP.
ENTRYPOINT ["/opt/nodeveyr/nodeveyr"]
CMD ["provider-serve"]

# Wings supplies the installation script as the container command.
FROM provider AS provider-installer
USER 0:0
ENTRYPOINT []
CMD ["bash"]
