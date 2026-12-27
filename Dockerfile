FROM node:22-alpine
LABEL org.opencontainers.image.title="is-this-agent-memory-safe" \
      org.opencontainers.image.description="Scan agent memory and instruction files for persistent instruction poisoning." \
      org.opencontainers.image.source="https://github.com/9bzero/is-this-agent-memory-safe" \
      org.opencontainers.image.licenses="MIT"
ENV NODE_ENV=production
WORKDIR /app
COPY package.json README.md LICENSE ./
COPY src ./src
COPY benchmark ./benchmark
USER node
ENTRYPOINT ["node", "/app/src/cli.js"]
CMD ["--help"]
