#!/usr/bin/env bash
# Breaks real PostgreSQL servers in throw-away containers and compares the cause that pg-conn-check names.
# usage: bash tests/containers.sh        (needs Docker; removes only what it created)
set -euo pipefail
cd "$(dirname "$0")/.."
pg=postgres:16-alpine
py=python:3.13-alpine
id=pgcc-test-$$
failed=0
certs=$(mktemp -d)
cleanup() {
  docker rm -fv $(docker ps -aq --filter "name=$id") >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
  rm -rf "$certs"
}
trap cleanup EXIT
docker pull -q "$pg"
docker pull -q "$py"
docker network create "$id" >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=db -keyout "$certs/key" -out "$certs/crt" 2>/dev/null
chmod 755 "$certs" && chmod 644 "$certs"/*

server() { # name, extra server options...
  local name=$1
  shift
  docker run -d --name "$id-$name" --network "$id" --network-alias "$name" --memory 160m -v "$certs:/certs:ro" \
    -e POSTGRES_PASSWORD=right -p 127.0.0.1::5432 --entrypoint sh "$pg" -c '
      install -m 600 -o postgres /certs/key /tmp/key
      exec docker-entrypoint.sh postgres "$@"' sh -c shared_buffers=16MB "$@" >/dev/null
}

ready() { # wait for the final server, not for the temporary one that runs the first setup
  for _ in $(seq 60); do
    if docker logs "$id-$1" 2>&1 | grep -q "init process complete" &&
      docker exec "$id-$1" pg_isready -q 2>/dev/null; then return; fi
    sleep 1
  done
  echo "FAIL  $1 did not start"
  docker logs "$id-$1" | tail -5
  exit 1
}

sql() { docker exec -u postgres "$id-$1" psql -qAtc "$2" >/dev/null; }

tool() { # docker options up to --, then arguments
  local opts=()
  while [ "$1" != -- ]; do opts+=("$1"); shift; done
  shift
  docker run --rm -v "$PWD/src:/src:ro" -e PYTHONPATH=/src -e PYTHONDONTWRITEBYTECODE=1 \
    ${opts[@]+"${opts[@]}"} "$py" python -m pg_conn_check --timeout 3 --json "$@" || true
}

expect() { # "verdict", then like tool
  local expected=$1 got
  shift
  got=$(tool "$@" | python3 -c '
import json, sys
r = json.load(sys.stdin)
last = r["attempts"][-1] if r["attempts"] else {}
print(*([c["kind"] for c in r["causes"]] or ["ok", last["result"], last["auth"], last["tls"].split("v")[0]]))')
  if [ "$got" = "$expected" ]; then echo "ok    $expected"; else echo "FAIL  expected '$expected', got '$got'"; failed=1; fi
}

server db -c max_connections=5 -c superuser_reserved_connections=1
server tls -c ssl=on -c ssl_cert_file=/certs/crt -c ssl_key_file=/tmp/key
server lonely -c listen_addresses=localhost
ready db
ready tls
ready lonely
net=(--network "$id")

expect "ok auth scram-sha-256 not offered" "${net[@]}" -- db
expect "ok logged-in scram-sha-256 not offered" "${net[@]}" -e PGPASSWORD=right -- db --login
expect "ok logged-in scram-sha-256 TLS" "${net[@]}" -e PGPASSWORD=right -- tls --login
expect "wrong-password" "${net[@]}" -e PGPASSWORD=wrong -- db --login
expect "wrong-password" "${net[@]}" -e PGPASSWORD=right -- db --login -U nobody
expect "no-database" "${net[@]}" -e PGPASSWORD=right -- db --login -d nothing
expect "no-tls" "${net[@]}" -- db --sslmode require
expect "refused" "${net[@]}" -- lonely
expect "refused" "${net[@]}" -- db:5433
expect "in-container" "${net[@]}" -- localhost
expect "no-service" "${net[@]}" -- no-such-host
expect "timeout" "${net[@]}" -- 192.0.2.1

# the published port of a server that listens only on localhost in its container
port=$(docker port "$id-lonely" 5432 | head -1)
expect "closed" --network host -- "$port"

# other programs on the port: one waits for a request, one greets first
docker run -d --name "$id-web" --network "$id" --network-alias web "$py" python -m http.server 5432 >/dev/null
docker run -d --name "$id-ssh" --network "$id" --network-alias ssh "$py" \
  sh -c 'while true; do echo SSH-2.0-test | nc -l -p 5432; done' >/dev/null
sleep 2
expect "silent" "${net[@]}" -- web
expect "not-postgres" "${net[@]}" -- ssh

# md5, and a database that does not exist without any password
sql db "ALTER SYSTEM SET password_encryption = 'md5'"
sql db "SELECT pg_reload_conf()"
sleep 1
sql db "CREATE ROLE old LOGIN PASSWORD 'right'"
docker exec "$id-db" sh -c 'sed -i "1i host all old all md5\nhost all postgres all trust\nhost all blocked all reject" "$PGDATA/pg_hba.conf"'
sql db "SELECT pg_reload_conf()"
sleep 1
expect "ok logged-in md5 not offered" "${net[@]}" -e PGPASSWORD=right -- db --login -U old -d postgres
expect "ok auth ok not offered" "${net[@]}" -- db
expect "hba-reject" "${net[@]}" -- db -U blocked

# pg_hba.conf with TLS only, then with nothing
docker exec "$id-tls" sh -c 'echo "local all all trust
hostssl all all all scram-sha-256" > "$PGDATA/pg_hba.conf"'
sql tls "SELECT pg_reload_conf()"
sleep 1
expect "ok auth scram-sha-256 TLS" "${net[@]}" -- tls
expect "hba-tls-only" "${net[@]}" -- tls --sslmode disable
docker exec "$id-tls" sh -c 'echo "local all all trust" > "$PGDATA/pg_hba.conf"'
sql tls "SELECT pg_reload_conf()"
sleep 1
expect "no-hba" "${net[@]}" -- tls

# all slots taken
for _ in 1 2 3 4 5; do docker exec -d -u postgres "$id-db" psql -c "SELECT pg_sleep(60)"; done
sleep 3
expect "too-many" "${net[@]}" -- db

# a standby that never becomes ready
docker exec "$id-lonely" sh -c 'touch "$PGDATA/standby.signal"
echo "hot_standby = off
restore_command = '"'false'"'" >> "$PGDATA/postgresql.conf"'
docker restart -t 20 "$id-lonely" >/dev/null
sleep 4
expect "recovery" --network "container:$id-lonely" -- 127.0.0.1

docker stop -t 20 "$id-tls" >/dev/null
expect "no-service" "${net[@]}" -- tls
exit $failed
