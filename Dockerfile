# syntax=docker/dockerfile:1
# Warden dashboard + CLI with the syn-based AST engine.
#
#   docker build -t warden .
#   docker run --rm -p 127.0.0.1:4173:4173 -v "$PWD:/project" warden        # dashboard on http://localhost:4173
#   docker run --rm -v "$PWD:/project" warden check /project                # one-off gate run
#
# Publish the port on 127.0.0.1 only: the dashboard has no authentication.

FROM node:22.23.5-alpine3.24 AS client
WORKDIR /src
COPY package.json package-lock.json ./
COPY backend/package.json backend/
COPY client/package.json client/
RUN npm ci --workspace client --include-workspace-root=false
COPY client/ client/
RUN npm run build --workspace client

FROM rust:1.100.0-alpine3.24 AS ast
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY backend/ast/ ./
RUN cargo build --release --locked

FROM node:22.23.5-alpine3.24
ENV NODE_ENV=production \
    WARDEN_AST_BIN=/usr/local/bin/warden-ast
WORKDIR /app
COPY package.json package-lock.json ./
COPY backend/package.json backend/
COPY client/package.json client/
RUN npm ci --omit=dev --workspace backend --include-workspace-root=false && npm cache clean --force
COPY backend/bin backend/bin
COPY backend/src backend/src
COPY --from=client /src/client/dist client/dist
COPY --from=ast /src/target/release/warden-ast /usr/local/bin/warden-ast
RUN mkdir -p /project && chown node:node /project
USER node
WORKDIR /project
EXPOSE 4173
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- --header "Host: localhost" http://127.0.0.1:4173/api/health > /dev/null || exit 1
ENTRYPOINT ["node", "/app/backend/bin/warden.js"]
CMD ["serve", "--host", "0.0.0.0", "--port", "4173", "--project", "/project"]
