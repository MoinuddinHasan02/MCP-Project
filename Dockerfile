# TrueIntent Production Linux Container with Kernel eBPF Support
FROM ubuntu:22.04

LABEL maintainer="TrueIntent Team"
LABEL description="Linux eBPF kernel uprobe inspector & visualizer for autonomous MCP agents"

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1
ENV PYTHONIOENCODING=utf-8
ENV PYTHONUTF8=1

# Install Linux kernel tooling, BCC, LLVM/Clang and Python runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-dev \
    bpfcc-tools \
    libbpfcc \
    libbpfcc-dev \
    libbpf-dev \
    linux-headers-generic \
    clang \
    llvm \
    libelf-dev \
    curl \
    git \
    procps \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python requirements
COPY requirements.txt /app/requirements.txt
RUN pip3 install --no-cache-dir -r requirements.txt

# Copy complete project codebase
COPY . /app

EXPOSE 8080 8443 8444 9100

CMD ["python3", "frontend/app.py"]
