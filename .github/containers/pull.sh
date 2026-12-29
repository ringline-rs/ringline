# shellcheck shell=bash
# Pull a Docker official image from the first registry that serves it.
#
# Sourced by .github/nginx/run.sh and .github/containers/services.sh. No
# single anonymous registry is reliable from GitHub-hosted runners: Docker
# Hub's token endpoint has refused anonymous pulls with 429, and ECR Public
# has refused them with "Data limit exceeded". ECR Public and Docker Hub carry
# the Docker official images, and mirror.gcr.io caches the frequently pulled
# ones, so pull_image tries the registries in order and uses the first that
# serves the image. No credentials are used, so this works on fork PRs, which
# get no secrets.
#
# RINGLINE_REGISTRIES (space-separated prefixes) replaces the list, for
# example to test the fallback. DOCKER names the client (default docker; a
# podman works too).

ringline_registries=${RINGLINE_REGISTRIES:-public.ecr.aws/docker/library mirror.gcr.io/library docker.io/library}
docker=${DOCKER:-docker}

# pull_once REF: one pull, limited to RINGLINE_PULL_TIMEOUT seconds (default
# 120) when timeout(1) exists. Stock macOS has none, and there it has no limit.
pull_once() {
    if command -v timeout >/dev/null 2>&1; then
        timeout -k 10 "${RINGLINE_PULL_TIMEOUT:-120}" "$docker" pull "$1" >&2
    else
        "$docker" pull "$1" >&2
    fi
}

# pull_ref REF: pull REF unless it is already present. A pull that fails is
# tried once more; one that reaches the time limit is not. Returns non-zero if
# REF was not pulled.
pull_ref() {
    local ref=$1 status=0
    if "$docker" image inspect "$ref" >/dev/null 2>&1; then
        return 0
    fi
    pull_once "$ref" || status=$?
    case $status in
        0) return 0 ;;
        124 | 137)
            echo "pull.sh: $ref: no result after ${RINGLINE_PULL_TIMEOUT:-120} s" >&2
            return 1
            ;;
    esac
    sleep 5
    pull_once "$ref"
}

# pull_image NAME:TAG: pull NAME:TAG (e.g. redis:7) from the first registry in
# $ringline_registries that serves it, print the full reference pulled on
# stdout and the registry used on stderr. Exits the shell, naming every
# registry tried, when none serves it.
pull_image() {
    local image=$1 registry ref tried=()
    for registry in $ringline_registries; do
        ref=$registry/$image
        tried+=("$ref")
        if pull_ref "$ref"; then
            echo "pull.sh: $image from $registry" >&2
            echo "$ref"
            return 0
        fi
        echo "pull.sh: $ref failed; trying the next registry" >&2
    done
    echo "pull.sh: could not pull $image from any registry; tried: ${tried[*]}" >&2
    exit 1
}
