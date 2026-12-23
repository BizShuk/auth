#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
config_root="${XDG_CONFIG_HOME:-${HOME}/.config}/auth"

mkdir -p "$config_root/data" "$config_root/logs" "$project_root/tmp"
ln -sfn "$config_root" "$project_root/tmp/config"

printf "%s config link: %s -> %s\n" "auth" "$project_root/tmp/config" "$config_root"
