FROM node:22-alpine
LABEL org.opencontainers.image.title="should-this-tool-call-run" \
      org.opencontainers.image.description="Policy firewall for AI tool calls: offline check, MCP config audit, live MCP proxy." \
      org.opencontainers.image.source="https://github.com/9bzero/should-this-tool-call-run" \
      org.opencontainers.image.licenses="MIT"
ENV NODE_ENV=production
WORKDIR /app
COPY package.json README.md LICENSE ./
COPY src ./src
COPY benchmark ./benchmark
USER node
ENTRYPOINT ["node", "/app/src/cli.js"]
CMD ["--help"]
