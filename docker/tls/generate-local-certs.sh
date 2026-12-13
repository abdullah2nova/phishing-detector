#!/bin/sh
# Create a throwaway certificate authority and a server certificate for the
# PostgreSQL container of docker-compose.prod.yml, so the API connects with
# sslmode=verify-full exactly as in production.
#
#   sh docker/tls/generate-local-certs.sh        # writes docker/tls/local/
#   MSYS_NO_PATHCONV=1 sh docker/tls/generate-local-certs.sh   # Git Bash on Windows
#
# FOR LOCAL AND CI USE ONLY. A real deployment uses the managed database's CA
# (docs/DEPLOYMENT.md). The output directory is git-ignored; the CA key is
# deleted after signing, so nothing can be signed with it later.
set -eu

out_dir="$(dirname "$0")/local"
if [ -e "$out_dir/server.crt" ]; then
    echo "Certificates already exist in $out_dir (delete the directory to regenerate)."
    exit 0
fi
mkdir -p "$out_dir"
cd "$out_dir"
umask 077

openssl req -x509 -new -nodes -newkey rsa:3072 -sha256 -days 30 \
    -subj "/CN=Phishing Guard local test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout ca.key -out ca.crt

openssl req -new -nodes -newkey rsa:3072 -sha256 \
    -subj "/CN=postgres" -keyout server.key -out server.csr

cat > server.ext <<'EXT'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:postgres,DNS:localhost
EXT
openssl x509 -req -sha256 -days 30 -in server.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -extfile server.ext -out server.crt

rm -f ca.key ca.srl server.csr server.ext
# The CA certificate is public and must be readable by the API's unprivileged
# user. The server key stays private: the PostgreSQL container copies it as
# root, with mode 0600, before the server starts.
chmod 644 ca.crt server.crt
chmod 600 server.key
echo "Wrote $(pwd)/ca.crt, server.crt and server.key (valid 30 days)."
