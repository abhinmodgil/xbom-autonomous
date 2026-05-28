FROM python:3.11.9-slim-bookworm

ARG SYFT_VERSION=1.44.0
ARG CYCLONEDX_CLI_VERSION=0.32.0
ARG DEPENDENCY_CHECK_VERSION=12.1.9
ARG TARGETARCH

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/opt/dependency-check/bin:${PATH}"

WORKDIR /workspace

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        libicu72 \
        openjdk-17-jre-headless \
        unzip \
    && rm -rf /var/lib/apt/lists/*

RUN case "${TARGETARCH}" in \
        amd64) export SYFT_ARCH=amd64 ;; \
        arm64) export SYFT_ARCH=arm64 ;; \
        *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${SYFT_ARCH}.tar.gz" \
        -o /tmp/syft.tar.gz \
    && tar -xzf /tmp/syft.tar.gz -C /usr/local/bin syft \
    && rm /tmp/syft.tar.gz

RUN case "${TARGETARCH}" in \
        amd64) export CYCLONEDX_ARCH=x64 ;; \
        arm64) export CYCLONEDX_ARCH=arm64 ;; \
        *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/CycloneDX/cyclonedx-cli/releases/download/v${CYCLONEDX_CLI_VERSION}/cyclonedx-linux-${CYCLONEDX_ARCH}" \
        -o /usr/local/bin/cyclonedx \
    && chmod +x /usr/local/bin/cyclonedx

RUN curl -fsSL "https://github.com/dependency-check/DependencyCheck/releases/download/v${DEPENDENCY_CHECK_VERSION}/dependency-check-${DEPENDENCY_CHECK_VERSION}-release.zip" \
        -o /tmp/dependency-check.zip \
    && unzip -q /tmp/dependency-check.zip -d /opt \
    && rm /tmp/dependency-check.zip

COPY requirements.txt .
RUN python -m pip install --upgrade pip==25.0.1 \
    && python -m pip install -r requirements.txt

COPY . .
RUN python -m pip install -e . --no-build-isolation

RUN syft version \
    && cyclonedx --version \
    && dependency-check.sh --version \
    && python -c "import importlib.metadata; print(importlib.metadata.version('spdx-tools'))" \
    && xbom --help

CMD ["bash"]
