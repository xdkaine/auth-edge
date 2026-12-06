#!/bin/sh
set -eu

if [ ! -s /var/lib/samba/private/sam.ldb ]; then
    rm -f /etc/samba/smb.conf
    samba-tool domain provision --realm=LAB.EXAMPLE.TEST --domain=LAB --server-role=dc \
        --dns-backend=SAMBA_INTERNAL --host-name=dc \
        --option="posix:eadb = /var/lib/samba/private/eadb.tdb" \
        --adminpass="Aa8!$(openssl rand -hex 20)" >&2
    samba-tool user create auth-reader "$(cat /fixtures/ldap-password)" --mail-address=auth-reader@lab.example.test
    samba-tool user create auth-admin "$(cat /fixtures/admin-password)" --mail-address=auth-admin@lab.example.test

    python3 - <<'PY'
import base64, ldb
from samba.auth import system_session
from samba.samdb import SamDB
from samba.param import LoadParm
lp = LoadParm()
lp.load_default()
db = SamDB(url=lp.samdb_url(), session_info=system_session(lp), lp=lp)
row = db.search(base=db.domain_dn(), expression='(sAMAccountName=auth-admin)', attrs=['dn'])[0]
change = ldb.Message()
change.dn = row.dn
change['thumbnailPhoto'] = ldb.MessageElement(base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAwAAAAMCAIAAADZF8uwAAAACXBIWXMAAAPoAAAD6AG1e1JrAAAAFUlEQVQYlWNQqjhAEDGMKmIYhEEAAHl0wqEew1mpAAAAAElFTkSuQmCC'), ldb.FLAG_MOD_REPLACE, 'thumbnailPhoto')
db.modify(change)
PY

    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=Auth Compose Test CA' \
        -keyout /tmp/ca-key.pem -out /config/directory-ca.pem >/dev/null 2>&1
    chmod 644 /config/directory-ca.pem
    openssl req -newkey rsa:2048 -nodes -subj '/CN=dc.lab.example.test' \
        -keyout /var/lib/samba/private/directory-key.pem -out /tmp/directory.csr >/dev/null 2>&1
    printf 'subjectAltName=DNS:dc.lab.example.test\nextendedKeyUsage=serverAuth\n' >/tmp/directory.ext
    openssl x509 -req -in /tmp/directory.csr -CA /config/directory-ca.pem -CAkey /tmp/ca-key.pem \
        -CAcreateserial -out /var/lib/samba/private/directory-cert.pem -days 2 -extfile /tmp/directory.ext
    cp /config/directory-ca.pem /var/lib/samba/private/directory-ca.pem
    sed -i '/^\[global\]/a\\ttls enabled = yes\n\ttls keyfile = /var/lib/samba/private/directory-key.pem\n\ttls certfile = /var/lib/samba/private/directory-cert.pem\n\ttls cafile = /var/lib/samba/private/directory-ca.pem' /etc/samba/smb.conf
    chmod 600 /var/lib/samba/private/directory-key.pem
    rm -f /tmp/ca-key.pem
fi
exec samba --foreground --no-process-group --model=single
