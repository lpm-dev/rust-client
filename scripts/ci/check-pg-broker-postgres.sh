#!/usr/bin/env bash
# Verifies `lpm-pg-broker` against real PostgreSQL server versions (14-18) with
# TLS (verify-full) and SCRAM-SHA-256-PLUS channel binding.
set -euo pipefail

IMAGES=("$@")
if [ "${#IMAGES[@]}" -eq 0 ]; then
  IMAGES=(
    "postgres:14-alpine"
    "postgres:15-alpine"
    "postgres:16-alpine"
    "postgres:17-alpine"
    "postgres:18-alpine"
    "public.ecr.aws/supabase/postgres:17.6.1.143"
  )
fi

cargo test --locked -p lpm-pg-broker --test live_postgres --no-run

TMPDIR=$(mktemp -d /tmp/lpm-pg-broker-ci-XXXXXX)
CIDS=()
cleanup() {
  for cid in "${CIDS[@]:-}"; do
    docker rm -f "$cid" >/dev/null 2>&1 || true
  done
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

# Generate throwaway CA + localhost/127.0.0.1 leaf certificate (ECDSA P-256).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=LPM CI Test CA" -keyout "$TMPDIR/ca.key" -out "$TMPDIR/ca.crt" 2>/dev/null
cat > "$TMPDIR/ext.cnf" <<'EOF'
subjectAltName=DNS:localhost,IP:127.0.0.1
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=serverAuth
EOF
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=localhost" -keyout "$TMPDIR/server.key" -out "$TMPDIR/server.csr" 2>/dev/null
openssl x509 -req -in "$TMPDIR/server.csr" -CA "$TMPDIR/ca.crt" -CAkey "$TMPDIR/ca.key" \
  -CAcreateserial -out "$TMPDIR/server.crt" -days 1 -extfile "$TMPDIR/ext.cnf" 2>/dev/null
chmod 644 "$TMPDIR/server.crt" "$TMPDIR/ca.crt"
chmod 600 "$TMPDIR/server.key"

PORT=15540
for image in "${IMAGES[@]}"; do
  PORT=$((PORT + 1))
  CID="lpm-pg-ci-${PORT}-$$"
  CIDS+=("$CID")
  echo "==> Testing lpm-pg-broker against ${image} (TLS + SCRAM-SHA-256-PLUS) on 127.0.0.1:${PORT}"

  docker run -d --name "$CID" \
    --entrypoint sh \
    -e POSTGRES_PASSWORD=lpm_ci_test_pw \
    -e POSTGRES_HOST_AUTH_METHOD=scram-sha-256 \
    -e POSTGRES_INITDB_ARGS="--auth-host=scram-sha-256" \
    -v "$TMPDIR:/certs:ro" \
    -p "127.0.0.1:${PORT}:5432" \
    "$image" \
    -c 'cp /certs/server.crt /certs/server.key /tmp/ && chown postgres:postgres /tmp/server.key && chmod 600 /tmp/server.key && if [ -f /etc/postgresql/postgresql.conf ]; then exec docker-entrypoint.sh postgres -D /etc/postgresql -c ssl=on -c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key; else exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key; fi' >/dev/null

  ready=0
  for _ in $(seq 1 90); do
    if docker logs "$CID" 2>&1 | grep -q "PostgreSQL init process complete" \
      && docker exec "$CID" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1; then
      sleep 0.5
      ready=1
      break
    fi
    sleep 0.5
  done
  if [ "$ready" -ne 1 ]; then
    docker logs "$CID" || true
    echo "PostgreSQL container ${image} failed to become ready" >&2
    exit 1
  fi

  LPM_PG_TEST_HOST=127.0.0.1 \
  LPM_PG_TEST_PORT="$PORT" \
  LPM_PG_TEST_USER=postgres \
  LPM_PG_TEST_PASSWORD=lpm_ci_test_pw \
  LPM_PG_TEST_DB=postgres \
  LPM_PG_TEST_CA_PEM="$TMPDIR/ca.crt" \
  cargo test --locked -p lpm-pg-broker --test live_postgres -- --nocapture

  docker rm -f "$CID" >/dev/null 2>&1 || true
done
