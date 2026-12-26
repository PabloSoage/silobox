s=target/release/silobox
$s pull alpine
for i in golang:1-alpine ubuntu:24.04 python:3.12-slim postgres:17-alpine redis:alpine; do $s pull $i >/dev/null 2>&1; done
one() { echo "--- $*" | cut -c1-150; perl -e 'alarm 60; exec @ARGV' "$@" 2>&1 | tail -c ${SIZE:-3000}; echo "= ${PIPESTATUS[0]}"; }
one $s run golang:1-alpine go version
one $s run -v $PWD/tests/ends.go:/ends.go:ro golang:1-alpine sh -c "time go build -o /ends /ends.go && /ends"
one $s run ubuntu:24.04 sh -c "apt-key --help; echo \$?; gpgv --version; echo \$?; rm -f /nothing; echo \$?"
one $s run ubuntu:24.04 sh -c "apt-get update 2>&1 | tail -5; ls -la /tmp /etc/apt/trusted.gpg.d"
SIZE=8000 SILOBOX_TRACE=1 one $s run ubuntu:24.04 /usr/bin/apt-key verify /x /y
one $s run python:3.12-slim python -c "import ssl, sqlite3; print(ssl.OPENSSL_VERSION)"
one $s run python:3.12-slim pip install numpy
one $s run python:3.12-slim sh -c "pip install -q numpy; python -c 'import numpy; print(numpy.__version__, (numpy.ones((200,200)) @ numpy.ones((200,200))).sum())'"
one $s run -e POSTGRES_PASSWORD=x postgres:17-alpine
one $s run redis:alpine sh -c "redis-server --port 7000 & sleep 2; redis-cli -p 7000 ping; kill %1"
one $s run -m 32m alpine tail /dev/zero
one $s run -v $PWD/tests/overflow.c:/overflow.c:ro alpine sh -c "apk add -q gcc musl-dev && gcc -O1 -pthread -o /overflow /overflow.c && /overflow; echo \$?"
SILOBOX_TRACE=faults one $s run -v $PWD/tests/overflow.c:/overflow.c:ro alpine sh -c "apk add -q gcc musl-dev && gcc -O1 -pthread -o /overflow /overflow.c && /overflow; echo \$?"
time $s run --cpus 0.5 alpine sh -c 'i=0; while [ $i -lt 2000000 ]; do i=$((i+1)); done; times'
# 1798310758
