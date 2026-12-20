#!/data/data/com.termux/files/usr/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
  printf 'usage: %s INPUT REMOTE_PATH\n' "$0" >&2
  exit 2
fi

config_dir=${PHONE_MOVER_CONFIG_DIR:-"$HOME/.config/phone-mover"}
exec "$HOME/phone-mover" upload \
  --input "$1" \
  --base-url "${OPENLIST_BASE_URL:?set OPENLIST_BASE_URL}" \
  --username-file "$config_dir/username" \
  --password-file "$config_dir/openlist-password" \
  --encryption-password-file "$config_dir/encryption-password" \
  --remote-path "$2"
