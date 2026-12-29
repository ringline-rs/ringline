# shellcheck shell=bash
# Pull a Docker official image from the first registry that serves it.
#
# Sourced by .github/nginx/run.sh and .github/containers/services.sh. No
# single anonymous registry is reliable from GitHub-hosted runners: Docker
# Hub's token endpoint has refused anonymous pulls with 429, and ECR Public
# has refused them with "Data limit exceeded". ECR Public and Docker Hub carry
# the Docker official images, and mirror.gcr.io caches the frequently pulled
# ones (it answered 429 for hylang:1.0.0 where the other two served it), so
# pull_image tries the registries in order and uses the first that serves the
# image. No credentials are used, so
# this works on fork PRs, which get no secrets.
#
# RINGLINE_REGISTRIES (space-separated prefixes) replaces the list, for
# example to test the fallback. DOCKER names the client (default docker; a
# podman works too).

ringline_registries=${RINGLINE_REGISTRIES:-public.ecr.aws/docker/library mirror.gcr.io/library docker.io/library}
docker=${DOCKER:-docker}

# pull_ref REF: pull REF, trying twice, unless it is already present. Each
# attempt is limited to RINGLINE_PULL_TIMEOUT seconds (default 120) when
# timeout(1) exists; stock macOS has none, and there the pull has no limit.
# Returns non-zero if both attempts fail.
pull_ref() {
    local ref=$1 limit=()
    if command -v timeout >/dev/null 2>&1; then
        limit=(timeout "${RINGLINE_PULL_TIMEOUT:-120}")
    fi
    if "$docker" image inspect "$ref" >/dev/null 2>&1; then
        return 0
    fi
    "${limit[@]}" "$docker" pull "$ref" >&2 && return 0
    sleep 5
    "${limit[@]}" "$docker" pull "$ref" >&2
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
