#!/data/data/com.termux/files/usr/bin/sh
set -eu

config_dir=${PHONE_MOVER_CONFIG_DIR:-"$HOME/.config/phone-mover"}

if [ "$#" -eq 2 ] && [ "$1" = batch ]; then
  exec "$HOME/phone-mover" batch \
    --tasks "$2" \
    --storage-config "$config_dir/139-storage.json" \
    --encryption-password-file "$config_dir/encryption-password"
fi

if [ "$#" -eq 2 ]; then
  exec "$HOME/phone-mover" upload \
    --input "$1" \
    --storage-config "$config_dir/139-storage.json" \
    --encryption-password-file "$config_dir/encryption-password" \
    --remote-path "$2"
fi

printf 'usage: %s INPUT REMOTE_PATH\n' "$0" >&2
printf '       %s batch TASKS_JSON\n' "$0" >&2
exit 2
