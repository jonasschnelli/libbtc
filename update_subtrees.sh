#!/usr/bin/env sh
# Updates src/secp256k1 to a release of libsecp256k1 and commits it:
#   ./update_subtrees.sh v0.8.0
# https://github.com/bitcoin-core/secp256k1/releases lists the releases.
set -e

REMOTE=https://github.com/bitcoin-core/secp256k1
LOCAL_SUBDIR=src/secp256k1

if [ $# -ne 1 ]; then
    echo "Usage: $0 <release tag>, for example $0 v0.8.0" >&2
    exit 2
fi
TAG="$1"

cd "$(dirname "$0")"

# only a tag, never the development branch
git fetch --no-tags "$REMOTE" "refs/tags/$TAG"
COMMIT="$(git rev-parse --verify "FETCH_HEAD^{commit}")"

git subtree merge --squash --prefix "$LOCAL_SUBDIR" \
    --message "Merge subtree secp256k1 from $REMOTE $TAG" "$COMMIT"
