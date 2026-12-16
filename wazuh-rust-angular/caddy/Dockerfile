# Caddy with request limits (NGINX's limit_req): the plain image has none. Both versions are fixed.
FROM caddy:2.11.4-builder-alpine AS build
RUN xcaddy build v2.11.4 --with github.com/mholt/caddy-ratelimit@5625512f24f6f59d6f64fb3aafe5eecff0b286db

FROM caddy:2.11.4-alpine
COPY --from=build /usr/bin/caddy /usr/bin/caddy
RUN apk add --no-cache openssl
COPY start.sh /usr/local/bin/start.sh
RUN sed -i 's/\r$//' /usr/local/bin/start.sh && chmod 755 /usr/local/bin/start.sh
CMD ["start.sh"]
