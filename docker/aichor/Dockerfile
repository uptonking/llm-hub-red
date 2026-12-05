FROM ghcr.io/getpaseo/paseo:0.19.1@sha256:dea57169c3b9aaa6baab1ba0160aba960c6f1318eb47c7a571a0dad936297067

ARG GH_VERSION=2.106.1
ARG GH_SHA256=1bbab1a7006c882dcfb729ea48dd592958b0a681b38da26692018f941955266d
ARG CODEX_VERSION=0.174.0
ARG CLAUDE_CODE_VERSION=2.1.337
ARG OPENCODE_VERSION=1.19.6
ARG PI_CODING_AGENT_VERSION=1.8.0

LABEL org.opencontainers.image.source="https://github.com/uptonking/llm-hub-red" \
      org.opencontainers.image.description="Paseo v0.19.1 with bundled coding agent CLIs"

USER root
RUN set -eux; \
    archive="gh_${GH_VERSION}_linux_amd64.tar.gz"; \
    curl -fsSL --retry 3 "https://github.com/cli/cli/releases/download/v${GH_VERSION}/${archive}" -o "/tmp/${archive}"; \
    printf '%s  /tmp/%s\n' "${GH_SHA256}" "${archive}" | sha256sum -c -; \
    tar --extract --gzip --file "/tmp/${archive}" --strip-components=2 --directory /usr/local/bin "gh_${GH_VERSION}_linux_amd64/bin/gh"; \
    rm -f "/tmp/${archive}"; \
    gh --version | head -n 1

RUN set -eux; \
    npm install --global \
      "@openai/codex@${CODEX_VERSION}" \
      "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
      "opencode-ai@${OPENCODE_VERSION}" \
      "@earendil-works/pi-coding-agent@${PI_CODING_AGENT_VERSION}"; \
    for cmd in /usr/local/bin/codex.exe /usr/local/bin/claude.exe /usr/local/bin/opencode.exe /usr/local/bin/pi.exe; do \
      if [ -e "$cmd" ]; then ln -sf "$(basename "$cmd")" "${cmd%.exe}"; fi; \
    done; \
    command -v codex && command -v claude && command -v opencode && command -v pi; \
    npm cache clean --force
