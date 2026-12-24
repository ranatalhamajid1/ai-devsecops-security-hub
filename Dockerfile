FROM node:24-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY client/package.json client/
COPY server/package.json server/
RUN npm ci
COPY client client
COPY server server
RUN npm run build

FROM node:24-slim
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
COPY client/package.json client/
COPY server/package.json server/
RUN npm ci --omit=dev --workspace server && mkdir -p /app/server/data && chown node:node /app/server/data
COPY server server
COPY --from=build /app/client/dist client/dist
USER node
VOLUME /app/server/data
EXPOSE 4000
CMD ["node", "server/index.ts"]
