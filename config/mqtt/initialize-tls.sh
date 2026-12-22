#!/bin/sh
set -eu
umask 077

ca=/authority
if [ ! -s "$ca/key.pem" ] || [ ! -s "$ca/ca.pem" ]; then
    openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
        -subj '/CN=BridgeWatch MQTT Lab CA' -addext 'basicConstraints=critical,CA:TRUE' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$ca/key.tmp" -out "$ca/ca.tmp"
    mv "$ca/key.tmp" "$ca/key.pem"
    mv "$ca/ca.tmp" "$ca/ca.pem"
fi

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
for name in mosquitto detector hmi process historian simulator gateway enterprise bridge; do
    directory="/identities/$name"
    owner=10001
    certificate_use=clientAuth
    if [ "$name" = mosquitto ]; then owner=1883; certificate_use=serverAuth; fi
    if [ "$name" = bridge ]; then owner=1883; fi
    if ! cmp -s "$ca/ca.pem" "$directory/ca.pem" || [ ! -s "$directory/key.pem" ] \
        || ! openssl x509 -in "$directory/cert.pem" -checkend 604800 -noout >/dev/null 2>&1; then
        openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
            -subj "/CN=$name" -keyout "$scratch/key.pem" -out "$scratch/request.pem"
        printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n' "$certificate_use" > "$scratch/leaf.cnf"
        if [ "$name" = mosquitto ]; then printf 'subjectAltName=DNS:mosquitto\n' >> "$scratch/leaf.cnf"; fi
        openssl x509 -req -in "$scratch/request.pem" -days 397 -sha256 \
            -CA "$ca/ca.pem" -CAkey "$ca/key.pem" -set_serial "0x$(openssl rand -hex 16)" \
            -extfile "$scratch/leaf.cnf" -out "$scratch/cert.pem"
        cp "$scratch/key.pem" "$directory/key.pem"
        cp "$scratch/cert.pem" "$directory/cert.pem"
        cp "$ca/ca.pem" "$directory/ca.pem"
    fi
    chown "$owner:$owner" "$directory" "$directory/key.pem" "$directory/cert.pem" "$directory/ca.pem"
    chmod 0700 "$directory"
    chmod 0600 "$directory/key.pem"
done

chown 10001:10001 /plant /historian
chown 0:10001 /alert-channel
chmod 0750 /alert-channel
find /historian -maxdepth 1 -type f -name 'observations.sqlite3*' -exec chown 10001:10001 {} \;
