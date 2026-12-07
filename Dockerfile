FROM python:3.12-slim

# Core utilities the Bash playbooks shell out to. Optional heavy parsers
# (tshark, sleuthkit, exiftool) are intentionally not baked in: MetaPEAS
# reports degraded coverage when they are absent and the Python core
# fallbacks (decode engine, pcapscan) cover the common cases.
RUN apt-get update \
    && apt-get install -y --no-install-recommends file binutils coreutils ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/metapeas
COPY . /opt/metapeas

RUN chmod +x metapeas bin/*.sh tests/lib/*.sh tests/*.sh 2>/dev/null || true

ENTRYPOINT ["./metapeas"]
CMD ["--help"]
