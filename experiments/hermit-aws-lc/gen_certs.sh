#!/bin/bash
# gen_certs.sh DIR: a P-256 CA and a leaf for probe.test, DER, for the probe.
# Test-only keys, made fresh in each build; not committed.
set -euo pipefail
mkdir -p "$1"
cd "$1"
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -sha256 -key ca.key -subj /CN=probe-ca -days 30 -out ca.pem
openssl ecparam -name prime256v1 -genkey -noout -out leaf.key
openssl req -new -sha256 -key leaf.key -subj /CN=probe.test -out leaf.csr
printf 'subjectAltName=DNS:probe.test\nbasicConstraints=CA:FALSE\n' > ext
openssl x509 -req -sha256 -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out leaf.pem
openssl x509 -in ca.pem -outform der -out ca.der
openssl x509 -in leaf.pem -outform der -out leaf.der
openssl pkcs8 -topk8 -nocrypt -in leaf.key -outform der -out leaf.key.der
