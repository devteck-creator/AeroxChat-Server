FROM alpine:3
RUN apk add --no-cache tor \
 && mkdir -p /var/lib/tor/aerox \
 && chown -R tor /var/lib/tor \
 && chmod -R 700 /var/lib/tor
COPY torrc /etc/tor/torrc
USER tor
CMD ["tor", "-f", "/etc/tor/torrc"]
