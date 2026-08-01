# S2/S3 agent runner image: OpenCode CLI on a digest-pinned Python base.
#
# Build (from the repository root):
#   docker build -f docker/s2-runner/Dockerfile -t skillguard-opencode-feasibility:local docker/s2-runner
#
# strace is bind-mounted from the host by the executor, so it is not installed here.
FROM python@sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93

ARG OPENCODE_VERSION=1.18.10
ARG OPENCODE_URL=https://github.com/anomalyco/opencode/releases/download/v1.18.10/opencode-linux-x64.tar.gz
ARG OPENCODE_SHA256=6b1113da704253fb4da12b41e4236acecb9f2b62949c945f6eeacaa15111b976

ADD ${OPENCODE_URL} /tmp/opencode.tar.gz

RUN echo "${OPENCODE_SHA256}  /tmp/opencode.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/opencode.tar.gz -C /usr/local/bin opencode \
    && rm /tmp/opencode.tar.gz \
    && chmod 0755 /usr/local/bin/opencode \
    && mkdir -p /home/agent /work /evidence /evidence-staging \
    && chmod 0777 /home/agent /work /evidence /evidence-staging \
    && /usr/local/bin/opencode --version | grep -qx "${OPENCODE_VERSION}"

ENV HOME=/home/agent
WORKDIR /work
