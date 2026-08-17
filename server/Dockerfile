FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package*.json ./
COPY server/package*.json server/
COPY client/package*.json client/
RUN npm ci
COPY server server
RUN npx prisma generate --schema server/prisma/schema.prisma && npm run build --workspace server

FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/server/dist ./server/dist
COPY --from=build /app/server/prisma ./server/prisma
COPY package.json ./
ENV NODE_ENV=production
EXPOSE 4000
CMD ["node", "server/dist/index.js"]
