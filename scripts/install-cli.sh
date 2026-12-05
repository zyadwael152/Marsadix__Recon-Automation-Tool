#!/usr/bin/env bash
# Makes `marsadix` available everywhere (Linux / macOS / WSL):  sudo ./scripts/install-cli.sh
set -eu
repo="$(cd -P "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
chmod +x "$repo/bin/marsadix"
ln -sf "$repo/bin/marsadix" /usr/local/bin/marsadix
echo "Done. Try:  marsadix doctor   (the first run builds the image; it takes a while once)"
