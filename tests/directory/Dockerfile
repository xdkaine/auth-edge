FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends samba samba-ad-dc samba-ad-provision samba-dsdb-modules samba-vfs-modules ldap-utils openssl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY start.sh /usr/local/bin/start-directory
ENTRYPOINT ["/bin/sh", "/usr/local/bin/start-directory"]
