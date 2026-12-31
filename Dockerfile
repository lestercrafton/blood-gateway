FROM node:22-alpine

ARG WASM_TAR_SHA256=8a119a1365351254d125611410b05b50a743d90e1dd74d43916277e909f16940
ARG WASM_TAR_URL=https://github.com/lestercrafton/blood-gateway/releases/download/v0.3.0/blood-gateway-wasm-v0.3.0.tar.gz

WORKDIR /app

COPY package.json server.json glama.json README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE ./
COPY bin ./bin
COPY runtime ./runtime
COPY examples ./examples

RUN apk add --no-cache curl \
  && curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --max-time 120 \
       "${WASM_TAR_URL}" -o /tmp/wasm.tar.gz \
  && echo "${WASM_TAR_SHA256}  /tmp/wasm.tar.gz" | sha256sum -c - \
  && mkdir -p /app/dist \
  && tar -xzf /tmp/wasm.tar.gz -C /app/dist \
  && rm -f /tmp/wasm.tar.gz \
  && apk del curl \
  && node /app/bin/blood-gateway.mjs doctor > /dev/null \
  && chown -R node:node /app

USER node

ENTRYPOINT ["node", "/app/bin/blood-gateway.mjs", "mcp"]
