#!/usr/bin/env bash
# Start the Redis and Memcached the per-PR integration tests of ringline-redis
# and ringline-memcache run against, in Docker, on host ports 6379 and 11211,
# and wait until each answers.
#
# A step after checkout runs this rather than `services:`, because Actions
# pulls service containers before the first step from one registry, and a
# pull it cannot make fails the job. Here each image comes from the first
# registry that serves it (pull.sh).
#
# The containers are named ringline-redis and ringline-memcached
# (REDIS_CONTAINER and MEMCACHED_CONTAINER override them). REDIS_IMAGE and
# MEMCACHED_IMAGE, when set, are pulled as given instead.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=SCRIPTDIR/pull.sh
. "$here/pull.sh"

# answers PORT REQUEST REPLY: true if 127.0.0.1:PORT answers REQUEST with a
# first line that starts with REPLY.
answers() {
    local line
    # In a subshell, so that a SIGPIPE from the printf (the peer sent FIN, then
    # RST) ends the probe and not the script.
    line=$(
        exec 2>/dev/null
        exec 3<>"/dev/tcp/127.0.0.1/$1" &&
            printf '%s\r\n' "$2" >&3 &&
            IFS= read -r -t 2 line <&3 &&
            printf '%s' "$line"
    ) || return 1
    [[ $line == "$3"* ]]
}

# start NAME IMAGE PORT REQUEST REPLY
start() {
    local name=$1 image=$2 port=$3
    "$docker" rm -f "$name" >/dev/null 2>&1 || true
    "$docker" run -d --name "$name" -p "$port:$port" "$image" >&2
    for _ in $(seq 1 30); do
        if answers "$port" "$4" "$5"; then
            echo "services.sh: $name answers on 127.0.0.1:$port" >&2
            return 0
        fi
        sleep 1
    done
    echo "services.sh: $name did not answer on 127.0.0.1:$port" >&2
    "$docker" logs "$name" >&2
    exit 1
}

if [[ -n ${REDIS_IMAGE:-} ]]; then
    pull_ref "$REDIS_IMAGE" || { echo "services.sh: could not pull $REDIS_IMAGE" >&2; exit 1; }
    redis=$REDIS_IMAGE
else
    redis=$(pull_image redis:7)
fi
if [[ -n ${MEMCACHED_IMAGE:-} ]]; then
    pull_ref "$MEMCACHED_IMAGE" || { echo "services.sh: could not pull $MEMCACHED_IMAGE" >&2; exit 1; }
    memcached=$MEMCACHED_IMAGE
else
    memcached=$(pull_image memcached:1.6)
fi

start "${REDIS_CONTAINER:-ringline-redis}" "$redis" 6379 PING +PONG
start "${MEMCACHED_CONTAINER:-ringline-memcached}" "$memcached" 11211 version VERSION
