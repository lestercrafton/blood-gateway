#!/usr/bin/env sh
# Checksum-verified installer for blood-gateway v0.3.1 (Node.js >= 20, zero npm deps).
set -eu

VERSION="${BLOOD_GATEWAY_VERSION:-0.3.1}"
INSTALL_DIR="${BLOOD_GATEWAY_HOME:-$HOME/.blood-gateway}"
BASE_URL="https://github.com/lestercrafton/blood-gateway/releases/download/v${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

command -v node >/dev/null 2>&1 || { echo "error: node >= 20 is required" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "error: curl is required" >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "error: tar is required" >&2; exit 1; }

PKG_TGZ="lestercrafton-blood-gateway-${VERSION}.tgz"
WASM_TGZ="blood-gateway-wasm-v${VERSION}.tar.gz"

echo "Downloading blood-gateway v${VERSION} release artifacts..."
curl -fsSL -o "$TMP_DIR/$PKG_TGZ" "$BASE_URL/$PKG_TGZ"
curl -fsSL -o "$TMP_DIR/$WASM_TGZ" "$BASE_URL/$WASM_TGZ"
curl -fsSL -o "$TMP_DIR/SHA256SUMS" "$BASE_URL/SHA256SUMS"

rm -rf "$INSTALL_DIR/app" "$INSTALL_DIR/dist"
mkdir -p "$INSTALL_DIR/app" "$INSTALL_DIR/dist"
tar -xzf "$TMP_DIR/$PKG_TGZ" --strip-components=1 -C "$INSTALL_DIR/app"
tar -xzf "$TMP_DIR/$WASM_TGZ" -C "$INSTALL_DIR/dist"

echo "Verifying WASM SHA-256 checksums..."
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$INSTALL_DIR/dist/wasm" && sha256sum -c "$TMP_DIR/SHA256SUMS")
else
  (cd "$INSTALL_DIR/dist/wasm" && shasum -a 256 -c "$TMP_DIR/SHA256SUMS")
fi

mkdir -p "$HOME/.local/bin"
cat > "$HOME/.local/bin/blood-gateway" <<EOF
#!/usr/bin/env sh
export BLOOD_GATEWAY_WASM_DIR="$INSTALL_DIR/dist/wasm"
exec node "$INSTALL_DIR/app/bin/blood-gateway.mjs" "\$@"
EOF
chmod +x "$HOME/.local/bin/blood-gateway"
echo "Installed blood-gateway v${VERSION} to $HOME/.local/bin/blood-gateway"
