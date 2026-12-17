FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
        libssl-dev \
        openssh-server \
        sudo \
        python3 \
        findutils \
    && rm -rf /var/lib/apt/lists/*

COPY docker/ironcored.c /opt/ironcored.c
# -fno-stack-protector / -no-pie: deliberately disabled for THIS binary
# only, to make the intended stack-buffer-overflow exploit reliably
# reachable in a CTF setting. See README "A deliberate, disclosed
# realism tradeoff" for exactly what this does and doesn't change about
# the underlying bugs. ASLR itself is left fully enabled -- the exploit
# targets a fixed non-PIE function address, not a stack/heap address, so
# system ASLR provides no protection against it either way.
RUN gcc -O0 -fno-stack-protector -no-pie -o /opt/ironcored /opt/ironcored.c -lssl -lcrypto \
    && strip /opt/ironcored \
    && rm /opt/ironcored.c

COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 8900 22

ENTRYPOINT ["/opt/entrypoint.sh"]
