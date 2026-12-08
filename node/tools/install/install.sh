#!/bin/sh
# Goose3 wallet (test network): put the program in your menu (no root, nothing outside your
# home folder). Its names differ from the goosecoin-2 wallet's (goosecoin-wallet.desktop, ~/.local/bin/goosecoin),
# so installing or removing this one never touches that one.
#   ./install.sh              copy goosecoin-wallet to ~/.local/bin and add a menu entry
#   ./install.sh --uninstall  remove the program and the menu entry (your wallet's data stays)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
bin="$HOME/.local/bin/goosecoin-wallet"
icon="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps/goosecoin3-wallet.png"
desk="${XDG_DATA_HOME:-$HOME/.local/share}/applications/goosecoin3-wallet.desktop"
if [ "${1:-}" = "--uninstall" ]; then
  rm -f "$bin" "$icon" "$desk"
  echo "Removed the Goose3 wallet program and menu entry. Your wallet's data folder was not touched."
  exit 0
fi
mkdir -p "$(dirname "$bin")" "$(dirname "$icon")" "$(dirname "$desk")"
cp "$here/goosecoin-wallet" "$bin.new" && chmod 755 "$bin.new" && mv -f "$bin.new" "$bin"
[ -f "$here/goosecoin-wallet.png" ] && cp "$here/goosecoin-wallet.png" "$icon"
cat > "$desk" <<DESK
[Desktop Entry]
Type=Application
Name=Goose3 wallet (test network)
Comment=Mine, send and receive GOOSE
Exec="$bin"
Icon=goosecoin3-wallet
Terminal=false
Categories=Finance;
DESK
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q "$(dirname "$desk")" || true
echo "Installed: $bin"
echo "Open it from your menu (Goose3 wallet (test network)) or run: goosecoin-wallet"
