FROM alpine:3.21

LABEL org.opencontainers.image.source="https://github.com/uptonking/llm-hub-red"

RUN apk add --no-cache \
    bash \
    ansible-core \
    openssh-client \
    git \
    curl \
    jq \
    python3 \
    py3-yaml \
    py3-ruamel.yaml \
    py3-jinja2 \
    py3-cryptography \
    py3-jmespath \
    py3-dnspython \
    age \
    sops

COPY requirements.yml /tmp/requirements.yml
RUN ansible-galaxy collection install -r /tmp/requirements.yml -p /usr/share/ansible/collections \
    && rm -f /tmp/requirements.yml

WORKDIR /workspace
