# Marsadix - full image (every external tool pre-installed).
#   docker compose run --rm marsadix doctor
#   docker compose run --rm marsadix scan example.com
# Stage 1 compiles the tools (Go toolchain + caches stay here); stage 2 is small.

FROM golang:1.23-bookworm AS tools
ENV DEBIAN_FRONTEND=noninteractive USER=root
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl unzip ca-certificates git make gcc libc6-dev libpcap-dev file \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/install-tools.sh /tmp/install-tools.sh
# install-tools.sh exits 1 if any tool fails -> the build fails loudly, no half-image
RUN bash /tmp/install-tools.sh /out

FROM python:3.12-slim
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap libpcap0.8 ca-certificates whatweb \
    && rm -rf /var/lib/apt/lists/*
COPY --from=tools /out/ /usr/local/bin/

WORKDIR /opt/marsadix
COPY pyproject.toml README.md ./
COPY marsadix marsadix
COPY resolvers.txt config.example.toml /opt/marsadix/
RUN pip install --no-cache-dir .

# uid 1000 = the usual first user on Linux hosts, so ./data stays writable for you
RUN useradd --uid 1000 --create-home --home-dir /home/marsadix marsadix \
    && mkdir -p /data/output && chown -R marsadix:marsadix /data /home/marsadix
USER marsadix
# nuclei templates baked in so the first scan does not need to download them
RUN nuclei -update-templates -silent || echo "nuclei templates: will download on first use"
RUN for t in subfinder assetfinder chaos httpx katana dnsx naabu nuclei gau ffuf alterx massdns puredns amass findomain nmap; do \
      command -v "$t" >/dev/null || { echo "Missing tool: $t" >&2; exit 1; }; done

WORKDIR /data
VOLUME ["/data"]
ENV MARSADIX_OUTPUT_DIR=/data/output
ENTRYPOINT ["marsadix", "--db", "/data/marsadix.db"]
CMD ["--help"]
