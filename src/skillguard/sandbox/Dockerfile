FROM python:3.13-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends nodejs strace \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65534 skillguard \
    && useradd --uid 65534 --gid 65534 --no-create-home --shell /usr/sbin/nologin skillguard

USER 65534:65534
WORKDIR /tmp
ENTRYPOINT ["/usr/bin/strace"]
