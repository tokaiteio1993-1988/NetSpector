#!/usr/bin/env bash
# NetSpector installer - https://github.com/tokaiteio1993-1988/NetSpector
# Installs NetSpector as the "netspector" command (script + Logo folder, so reports keep their logos).
#   ./install.sh               -> install for the current user (~/.local)
#   sudo ./install.sh --system -> install system-wide (/usr/local)
#   ./install.sh --uninstall   -> uninstall (add --system for a system-wide install)
set -euo pipefail

NAME="netspector"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="user"; ACTION="install"

for arg in "$@"; do
  case "$arg" in
    --system) MODE="system" ;;
    --uninstall) ACTION="uninstall" ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "[NetSpector] Unknown option: $arg"; exit 1 ;;
  esac
done

if [ "$MODE" = "system" ]; then PREFIX="/usr/local"; else PREFIX="$HOME/.local"; fi
BIN_DIR="$PREFIX/bin"
SHARE_DIR="$PREFIX/share/$NAME"
LINK="$BIN_DIR/$NAME"

if [ "$ACTION" = "uninstall" ]; then
  rm -f "$LINK"
  rm -rf "$SHARE_DIR"
  echo "[NetSpector] Uninstalled ($LINK, $SHARE_DIR)."
  echo "[NetSpector] Your language preference is kept in ~/.config/netspector (delete it manually if you want)."
  exit 0
fi

command -v python3 >/dev/null 2>&1 || { echo "[NetSpector] Error: python3 is required (e.g. sudo apt install python3)"; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' \
  || { echo "[NetSpector] Error: Python 3.8 or newer is required."; exit 1; }
[ -f "$SRC_DIR/netspector.py" ] || { echo "[NetSpector] Error: netspector.py not found next to install.sh"; exit 1; }

mkdir -p "$BIN_DIR" "$SHARE_DIR"
install -m 755 "$SRC_DIR/netspector.py" "$SHARE_DIR/netspector.py"
if [ -d "$SRC_DIR/Logo" ]; then
  rm -rf "$SHARE_DIR/Logo"
  cp -r "$SRC_DIR/Logo" "$SHARE_DIR/Logo"
fi
ln -sf "$SHARE_DIR/netspector.py" "$LINK"
echo "[NetSpector] Installed: $LINK -> $SHARE_DIR/netspector.py"

if [ "$MODE" = "user" ] && [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
  LINE='export PATH="$HOME/.local/bin:$PATH"'
  for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
    if [ -f "$rc" ] && ! grep -qF "$LINE" "$rc"; then
      echo "$LINE" >> "$rc"
      echo "[NetSpector] PATH updated in $rc"
    fi
  done
  echo "[NetSpector] Open a new terminal (or run: source ~/.bashrc) to use '$NAME'."
fi

echo "[NetSpector] Check the installation with: $NAME --version"
echo "[NetSpector] Keep it up to date with:     $NAME --update"
