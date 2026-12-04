#!/bin/bash

set -euox pipefail

# Upstream releases. go-crypto >= v1.5.0 adds post-quantum OpenPGP
# (ML-KEM + X25519/X448 encryption, ML-DSA and SLH-DSA signatures).
GOPENPGP_VERSION="v2.11.1"
GO_CRYPTO_VERSION="v1.5.2"

ROOT_PATH="$(cd "$(dirname "$0")/.." && pwd)"
PATCH_PATH="$ROOT_PATH/patch"

export GOPATH="$(pwd)/go"
export PATH="$PATH:$GOPATH/bin"

OUTPUT_PATH="go/dist"
CHECKOUT_PATH="go/checkout"
GOPENPGP_PATH="$CHECKOUT_PATH/gopenpgp"
GO_CRYPTO_PATH="$CHECKOUT_PATH/go-crypto"

rm -rf "$CHECKOUT_PATH"
mkdir -p "$OUTPUT_PATH"
mkdir -p "$CHECKOUT_PATH"

# Clone an upstream release and apply the passforios patches kept in patch/<name>.
clone_and_patch() {
  local repo="$1" version="$2" path="$3" name="$4"
  git clone --depth 1 --branch "$version" "https://github.com/ProtonMail/$repo.git" "$path"
  for patch in "$PATCH_PATH/$name"/*.patch; do
    git -C "$path" apply --verbose "$patch"
  done
}

clone_and_patch go-crypto "$GO_CRYPTO_VERSION" "$GO_CRYPTO_PATH" go-crypto
clone_and_patch gopenpgp "$GOPENPGP_VERSION" "$GOPENPGP_PATH" gopenpgp

pushd "$GOPENPGP_PATH"
go mod edit -replace "github.com/ProtonMail/go-crypto=../go-crypto"
mkdir -p dist
go get golang.org/x/mobile/cmd/gomobile@latest
go get golang.org/x/mobile/cmd/gobind@latest
go build golang.org/x/mobile/cmd/gomobile
go build golang.org/x/mobile/cmd/gobind
./gomobile init
./gomobile bind -tags mobile -target ios -iosversion 13.0 -v -x -ldflags="-s -w" -o dist/Gopenpgp.xcframework \
  github.com/ProtonMail/gopenpgp/v2/crypto \
  github.com/ProtonMail/gopenpgp/v2/armor \
  github.com/ProtonMail/gopenpgp/v2/constants \
  github.com/ProtonMail/gopenpgp/v2/models \
  github.com/ProtonMail/gopenpgp/v2/subtle \
  github.com/ProtonMail/gopenpgp/v2/helper
popd

cp -r "$GOPENPGP_PATH/dist/Gopenpgp.xcframework" "$OUTPUT_PATH"

