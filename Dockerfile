# The image for the containers: Theta and nothing else.
#
# The old image holds a whole system: Postgres, Redis, a collector, Node,
# nginx and a start script that begins as root. This one holds Theta and
# nothing else. All of our containers use it, each with a user of its own,
# and none of them can change a file in it.
#
# Two stages: a builder that makes the environment, and the image that
# holds it. From the builder comes only what is needed at runtime: the
# environment, Python, letta/, alembic/, alembic.ini and the licence files.

# debian:trixie-slim by digest, so that the build is the same everywhere.
# digest = the OCI index sha (docker buildx imagetools inspect debian:trixie-slim;
# recorded 2026-12-29)
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS builder

ENV DEBIAN_FRONTEND=noninteractive \
    UV_NO_PROGRESS=1 \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_PYTHON_INSTALL_DIR=/app/uv-python \
    UV_CACHE_DIR=/tmp/uv_cache \
    UV_PROJECT_ENVIRONMENT=/app/.venv

# The compilers, and what the packages need to build themselves.
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        git \
        libpq-dev \
        python3-dev \
    && rm -rf /var/lib/apt/lists/*

# uv by digest, the same version as the old image uses.
COPY --from=ghcr.io/astral-sh/uv:0.9.18@sha256:5713fa8217f92b80223bc83aac7db36ec80a84437dbc0d04bbc659cae030d8c9 /uv /uvx /usr/local/bin/

WORKDIR /app

# The image's Python: one pinned uv-managed CPython under /app, the same
# minor CI tests on (.python-version 3.12). It must live under /app
# because the Landlock sandbox's allowed read paths cover /app but not
# /root, and the venv resolves its base interpreter through pyvenv.cfg's
# home.
RUN uv python install 3.12.12

# The dependencies first, so that a change of the source does not build
# them again. The same extras as the old image: postgres, sqlite, server
# and redis.
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
RUN uv sync --frozen --no-dev --python 3.12.12 \
    --extra postgres --extra sqlite --extra server --extra redis

# The source, and the package itself.
COPY letta/ letta/
COPY alembic/ alembic/
COPY alembic.ini ./
RUN uv pip install --python /app/.venv/bin/python --no-deps .

# One copy of the code. The package is installed in the environment,
# and the source is beside it - two copies, and which one a program
# uses depends on where it starts. The command `theta` finds the copy
# in the environment, and `letta/cli/migrate_cli.py` looks for
# `alembic.ini` beside its own package: beside the second copy there is
# none. So the copy in the environment goes, and a file in the
# environment points at the one that stays.
RUN rm -rf /app/.venv/lib/python3.12/site-packages/letta && \
    printf '%s\n' /app > /app/.venv/lib/python3.12/site-packages/theta.pth && \
    cd / && /app/.venv/bin/python -I -c "import letta; print(letta.__file__)" && \
    cd / && /app/.venv/bin/python -I -c "import alembic; print(alembic.__file__)"

# The venv must resolve its base interpreter inside /app (the Landlock
# sandbox's read rule covers /app but never /root): fail the build
# otherwise.
RUN case "$(grep '^home = ' /app/.venv/pyvenv.cfg | cut -d' ' -f3)" in \
        /app/*) ;; \
        *) echo "FATAL: the venv home is outside /app: $(grep '^home = ' /app/.venv/pyvenv.cfg)" >&2; exit 1 ;; \
    esac

# The runtime venv carries no build tooling: the venv bootstrap seeds
# wheel, and setuptools vendors wheel and jaraco.context copies under
# _vendor — none of which the runtime loads.
RUN rm -rf \
        /app/.venv/lib/python3.12/site-packages/wheel* \
        /app/.venv/lib/python3.12/site-packages/setuptools/_vendor/wheel-* \
        /app/.venv/lib/python3.12/site-packages/setuptools/_vendor/jaraco.context-*

# The managed CPython ships its own pip in its site-packages; the venv
# never loads it, and an unmanaged pip would surface in the Trivy gate —
# delete it from the managed tree.
RUN rm -rf /app/uv-python/cpython-3.12.12-linux-*/lib/python3.12/site-packages/pip \
        /app/uv-python/cpython-3.12.12-linux-*/lib/python3.12/site-packages/pip-*.dist-info \
        /app/uv-python/cpython-3.12.12-linux-*/lib/python3.12/site-packages/setuptools \
        /app/uv-python/cpython-3.12.12-linux-*/lib/python3.12/site-packages/setuptools-*.dist-info

# Windows on a screen: a server has none. Without this part of Python, the
# image needs no Tcl, no Tk and no X11.
RUN cd /app/uv-python/cpython-3.12.12-linux-*/lib && \
    rm -rf python3.12/tkinter python3.12/idlelib python3.12/turtledemo python3.12/turtle.py \
        python3.12/lib-dynload/_tkinter*.so libtcl* libtk* tcl* tk* itcl* thread*

# The Landlock exec rule covers /app/.venv/bin only, so the venv's
# interpreter must be a REAL binary there (a symlink to
# /app/uv-python/bin would be denied at exec time on its resolved path).
RUN set -e; \
    rm -f /app/.venv/bin/python /app/.venv/bin/python3 /app/.venv/bin/python3.12; \
    cp /app/uv-python/cpython-3.12.12-linux-*/bin/python3.12 /app/.venv/bin/python; \
    ln /app/.venv/bin/python /app/.venv/bin/python3; \
    ln /app/.venv/bin/python /app/.venv/bin/python3.12; \
    /app/.venv/bin/python -c "import json, ssl; print('stdlib-ok')"; \
    /app/.venv/bin/alembic --help > /dev/null

# Every file is compiled now, because nobody can write a .pyc later: the
# filesystem of a container is read-only. The packages of the environment
# and Python's own library too, or every start compiles thousands of
# files again. A few files of the packages cannot be compiled, and the
# build goes on there.
RUN /app/.venv/bin/python -m compileall -q /app/letta /app/alembic /app/.venv/lib/python3.12/site-packages /app/.venv/bin /app/uv-python/cpython-3.12.12-linux-*/lib/python3.12

# The two word lists of tiktoken are loaded now, into a folder that the
# setting for them names, because later there may be no internet.
RUN mkdir -p /app/tiktoken && \
    DATA_GYM_CACHE_DIR=/app/tiktoken /app/.venv/bin/python -c "import tiktoken; [tiktoken.get_encoding(name) for name in ('cl100k_base', 'o200k_base')]" && \
    ls -l /app/tiktoken


# The image itself: the same debian, with the few libraries that Theta
# needs while it runs.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS runtime

RUN DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        tzdata \
    && rm -rf /var/lib/apt/lists/*

# The users, with their names and without a shell: the server, the audit
# log's process, the migration, and the tools. The group of the tools is
# 22000, and /data/agent-files belongs to the server and to that group.
RUN groupadd --gid 22000 theta-tools && \
    groupadd --gid 21001 theta-server && \
    groupadd --gid 21002 theta-audit && \
    groupadd --gid 21003 theta-migrate && \
    useradd --uid 21001 --gid 21001 --shell /usr/sbin/nologin --no-create-home theta-server && \
    useradd --uid 21002 --gid 21002 --shell /usr/sbin/nologin --no-create-home theta-audit && \
    useradd --uid 21003 --gid 21003 --shell /usr/sbin/nologin --no-create-home theta-migrate && \
    for number in 0 1 2 3 4 5 6 7; do \
        useradd --uid $((22000 + number)) --gid 22000 --shell /usr/sbin/nologin --no-create-home "theta-tool-$number"; \
    done

# The folders that the containers use. A new volume takes these over, so
# they have to be right here.
RUN mkdir -p /data/theta /data/agent-files /data/audit /run/theta-tools /secrets /work && \
    chown 0:0 /data /run/theta-tools /secrets /work && \
    chmod 0755 /data /run/theta-tools /work && \
    chmod 0711 /secrets && \
    chown 21001:21001 /data/theta && \
    chmod 0700 /data/theta && \
    chown 21001:22000 /data/agent-files && \
    chmod 2750 /data/agent-files && \
    chown 21002:21002 /data/audit && \
    chmod 0700 /data/audit

# This file tells the server that it runs from the image: then it never
# starts without authentication (check_insecure_bind_host). A file,
# because whoever starts the container sets the environment variables.
RUN mkdir -p /etc/letta && \
    touch /etc/letta/from-the-image && \
    chown root:root /etc/letta/from-the-image && \
    chmod 0444 /etc/letta/from-the-image && \
    chmod 0555 /etc/letta

# The home of each of our users: it must exist, because the server's
# log file lives under it. It belongs to root, and nobody writes in it.
RUN for home in theta-server theta-audit theta-migrate theta-tool-0 theta-tool-1 theta-tool-2 theta-tool-3 theta-tool-4 theta-tool-5 theta-tool-6 theta-tool-7; do \
        mkdir -p "/home/$home"; \
        chown 0:0 "/home/$home"; \
        chmod 0755 "/home/$home"; \
    done

# From the builder comes only what is needed: the environment, Python,
# letta/, alembic/, alembic.ini and the licence files.
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/uv-python /app/uv-python
COPY --from=builder /app/letta /app/letta
COPY --from=builder /app/alembic /app/alembic
COPY --from=builder /app/alembic.ini /app/alembic.ini
COPY --from=builder /app/LICENSE /app/LICENSE
COPY --from=builder /app/NOTICE /app/NOTICE
COPY --from=builder /app/tiktoken /app/tiktoken

# Each library that a program in the image asks for is there. The build
# ends when one is missing: a program that cannot start is not a
# program. `ldd` takes one file at a time - with several it says
# nothing at all.
RUN set -eux; \
    DEBIAN_FRONTEND=noninteractive apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        libseccomp2 \
        libpq5; \
    rm -rf /var/lib/apt/lists/*; \
    missing="$(find /app -type f \( -name '*.so' -o -name '*.so.*' -o -name 'python3.*' \) -exec ldd {} \; 2>/dev/null | grep 'not found' | sort -u)"; \
    if [ -n "$missing" ]; then \
        echo "FATAL: these libraries are missing:" >&2; echo "$missing" >&2; exit 1; \
    fi; \
    echo "every library that a program asks for is there"

# The start script of the old image is not here: the containers have
# their own command. The locks of uv are not here either: nothing can
# write in the image.
RUN rm -f /app/letta/server/startup.sh /app/.venv/.lock /app/uv-python/.lock

# No program with setuid, setgid or capabilities: remove the bits that
# Debian brings along. The image gives rights away in no way at all.
RUN set -eux; \
    find / -xdev -perm /6000 -type f -print -exec chmod a-s {} + ; \
    if find / -xdev -perm /6000 -type f | grep -q .; then \
        echo "FATAL: a program still gives rights away" >&2; exit 1; \
    fi

# The programs that Debian brings along and that Theta does not need.
RUN set -eux; \
    rm -f /usr/bin/setpriv /usr/bin/chfn /usr/bin/chsh /usr/bin/expiry /usr/bin/gpasswd /usr/bin/newgrp /usr/bin/passwd /usr/bin/chage /usr/sbin/unix_chkpwd; \
    for name in setpriv chfn chsh expiry gpasswd newgrp passwd chage unix_chkpwd; do \
        if command -v "$name" >/dev/null 2>&1; then \
            echo "FATAL: $name is still in the image" >&2; exit 1; \
        fi; \
    done

# No setting here gives up a protection. A server without a key for the
# encryption refuses to start, and so it should.
ENV PATH="/app/.venv/bin:$PATH" \
    VIRTUAL_ENV=/app/.venv \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_GYM_CACHE_DIR=/app/tiktoken

WORKDIR /app

USER 21001:21001

EXPOSE 8283

CMD ["theta", "server", "--host", "0.0.0.0", "--port", "8283"]
