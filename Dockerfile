# syntax=docker/dockerfile:1
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS base
WORKDIR /app
RUN apk add --no-cache openssl

FROM base AS builder
COPY package.json package-lock.json prisma.config.ts ./
COPY prisma ./prisma
RUN npm ci --no-audit --no-fund && npm run prisma:generate

FROM builder AS migration
ARG VERSION=0.1.0-rc.8
ARG REVISION
LABEL org.opencontainers.image.title="Auth Edge migrations" org.opencontainers.image.version=$VERSION org.opencontainers.image.revision=$REVISION org.opencontainers.image.source="https://github.com/xdkaine/auth-edge"
COPY scripts/migrate.mjs scripts/instance-files.mjs ./scripts/
CMD ["node", "scripts/migrate.mjs"]

FROM builder AS dependencies
RUN npm prune --omit=dev --no-audit --no-fund

FROM base AS app
ARG VERSION=0.1.0-rc.8
ARG REVISION
LABEL org.opencontainers.image.title="Auth Edge" org.opencontainers.image.version=$VERSION org.opencontainers.image.revision=$REVISION org.opencontainers.image.source="https://github.com/xdkaine/auth-edge"
RUN apk add --no-cache su-exec
ENV NODE_ENV=production APP_REVISION=$VERSION
COPY --from=dependencies /app/node_modules ./node_modules
COPY package.json runtime-baseline.json runtime-portability.json ./
COPY lib ./lib
COPY runtime ./runtime
COPY scripts/run.mjs scripts/instance-files.mjs scripts/verify-runtime.mjs ./scripts/
RUN npm run build
EXPOSE 3003
ENTRYPOINT ["node", "scripts/run.mjs"]
CMD ["runtime/index.js"]
