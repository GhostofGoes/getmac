# SPDX-FileCopyrightText: 2017-2026 Christopher Goes
# SPDX-License-Identifier: MIT

# Build environment for Anthropic's OSS Scanner (https://red.anthropic.com/oss-scanner/).
# The scanner builds this with the repository root as the context, then audits /src
# with no network access, so everything the tests need is installed here.
# Check it locally from the repository root with:
#   docker build -f .oss-scanner/Dockerfile -t getmac-oss-scanner .
#   docker run --rm -it --network=none getmac-oss-scanner
FROM docker.io/library/python:3.14-trixie

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# The commands getmac runs on Linux, so the agent can try real lookups as well as
# the tests' recorded output: ip (iproute2), arp, ifconfig and netstat (net-tools),
# and arping (iputils). The tests themselves don't need any of them.
# hadolint ignore=DL3008
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        iproute2 net-tools iputils-arping \
    && rm -rf /var/lib/apt/lists/*

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_ROOT_USER_ACTION=ignore \
    PDM_CHECK_UPDATE=false

RUN pip install "pdm==2.29.8"

# Scanner contract: the checkout lives inside the image, at /src.
COPY . /src
WORKDIR /src

# getmac (editable) plus the test and lint groups, from the committed pdm.lock,
# into /src/.venv. Same as CI's "pdm sync -d -G test" and "-G lint".
RUN pdm sync -d -G test -G lint

# Use the environment built above directly, so nothing tries to resolve or sync
# packages once the network is gone. "pytest", "mypy", "ruff" and "getmac" all
# work from any directory.
ENV VIRTUAL_ENV=/src/.venv \
    PATH=/src/.venv/bin:$PATH

# Run the tests so the image is known to work, but don't fail the build on a test failure.
RUN pdm run test || echo "WARNING: pytest reported failures"
