FROM node:22.14.0-alpine3.21 AS build

WORKDIR /app
RUN npm install --global pnpm@10.15.1
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY frontend ./
RUN pnpm build

FROM nginx:1.27.2-alpine3.20 AS runtime
RUN addgroup -g 10001 -S sentinel && adduser -S -D -H -u 10001 -G sentinel sentinel \
    && mkdir -p /var/cache/nginx/client_temp /var/run \
    && chown -R sentinel:sentinel /var/cache/nginx /var/run /etc/nginx/conf.d
COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build --chown=sentinel:sentinel /app/dist /usr/share/nginx/html
USER sentinel
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/health || exit 1
CMD ["nginx", "-g", "daemon off;"]
