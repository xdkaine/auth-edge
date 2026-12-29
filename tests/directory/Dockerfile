FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends samba samba-ad-dc samba-ad-provision samba-dsdb-modules samba-vfs-modules ldap-utils openssl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY start.sh /usr/local/bin/start-directory
ENTRYPOINT ["/bin/sh", "/usr/local/bin/start-directory"]
