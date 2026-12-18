FROM alpine:3.22

ARG TARGETARCH

RUN apk add --no-cache ca-certificates tzdata

COPY --chmod=0755 docker-bin/${TARGETARCH}/wizdns /usr/local/bin/wizdns
COPY config.json /etc/wizdns/config.json

# The bundled config.json enables only UDP DNS on 0.0.0.0:53.
# Other listener ports are user-configured, for example TCP/53, DoT or DoQ/853,
# DoH/443, and metrics/9153 when global.metrics is enabled.
EXPOSE 53/udp

ENTRYPOINT ["/usr/local/bin/wizdns"]
CMD ["-c", "/etc/wizdns/config.json"]
