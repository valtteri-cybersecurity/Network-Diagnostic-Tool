FROM ubuntu:24.04

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        python3 \
        python3-venv \
        iputils-ping \
        iproute2 \
        bind9-dnsutils \
        libc-bin \
        hostname \
        network-manager \
        libegl1 \
        libgl1 \
        libxkbcommon0 && \
    rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/venv

ENV PATH="/opt/venv/bin:${PATH}" \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_INPUT=1 \
    QT_QPA_PLATFORM=offscreen \
    LIBGL_ALWAYS_SOFTWARE=1

WORKDIR /app

COPY requirements-pip.txt requirements-build.txt requirements-dev.txt /app/

RUN python -m pip install --no-cache-dir --require-hashes --only-binary=:all: --force-reinstall -r requirements-pip.txt && \
    python -m pip install --no-cache-dir --require-hashes --only-binary=:all: --force-reinstall -r requirements-dev.txt

COPY . .

RUN python -m pip install --no-index --no-deps --no-build-isolation --check-build-dependencies -e .

CMD ["bash"]
