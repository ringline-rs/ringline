#!/usr/bin/env bash
# Start the nginx the per-PR HTTP tests run against, in Docker, on host
# port 8443 (TCP and UDP), and wait until it answers over TLS.
#
# Prints the environment the tests read. In CI the output goes to $GITHUB_ENV.
# A self-signed certificate for localhost and 127.0.0.1 is generated in a new
# temporary directory; the tests trust that certificate and nothing else.
#
# The image comes from the first registry that serves nginx:1.28.0 (ECR
# Public, then mirror.gcr.io, then Docker Hub; see ../containers/pull.sh).
# NGINX_IMAGE, when set, is pulled as given instead.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=SCRIPTDIR/../containers/pull.sh
. "$here/../containers/pull.sh"
dir=$(mktemp -d)
name=${NGINX_CONTAINER:-ringline-nginx}

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$dir/key.pem" -out "$dir/cert.pem" -days 2 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
    -addext basicConstraints=critical,CA:FALSE >/dev/null
head -c $((1 << 20)) /dev/zero | tr '\0' 'x' > "$dir/large"
# nginx's worker runs as the image's nginx user and serves /srv/large.
chmod 644 "$dir/key.pem" "$dir/cert.pem" "$dir/large"

if [[ -n ${NGINX_IMAGE:-} ]]; then
    pull_ref "$NGINX_IMAGE" || { echo "run.sh: could not pull $NGINX_IMAGE" >&2; exit 1; }
    image=$NGINX_IMAGE
else
    image=$(pull_image nginx:1.28.0)
fi

"$docker" rm -f "$name" >/dev/null 2>&1 || true
"$docker" run -d --name "$name" \
    -p 8443:8443/tcp -p 8443:8443/udp \
    -v "$here/nginx.conf:/etc/nginx/nginx.conf:ro" \
    -v "$dir/cert.pem:/certs/cert.pem:ro" \
    -v "$dir/key.pem:/certs/key.pem:ro" \
    -v "$dir/large:/srv/large:ro" \
    "$image" >&2

for _ in $(seq 1 30); do
    if curl -sS --cacert "$dir/cert.pem" --resolve localhost:8443:127.0.0.1 \
        -o /dev/null https://localhost:8443/ 2>/dev/null; then
        break
    fi
    sleep 1
done
if ! curl -sS --cacert "$dir/cert.pem" --resolve localhost:8443:127.0.0.1 \
    https://localhost:8443/ >&2; then
    "$docker" logs "$name" >&2
    exit 1
fi

echo "RINGLINE_TEST_NGINX_ADDR=127.0.0.1:8443"
echo "RINGLINE_TEST_NGINX_HOST=localhost"
echo "RINGLINE_TEST_NGINX_CA=$dir/cert.pem"
