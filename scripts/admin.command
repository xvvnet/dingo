#!/bin/zsh -f
# Double-click on macOS, or run this script from a source checkout.
set -eu
umask 077

match_locale_tag() {
  local raw=${1:l}
  raw=${raw%%.*}
  raw=${raw%%@*}
  raw=${raw//_/-}
  case "$raw" in
    zh|zh-hans|zh-hans-*|zh-cn|zh-cn-*|zh-sg|zh-sg-*)
      print -r -- zh-Hans
      return 0
      ;;
    en|en-*)
      print -r -- en
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

detect_admin_lang() {
  local locale=${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}
  if [[ -n "$locale" && "${locale:u}" != "UTF-8" ]]; then
    local matched
    if matched=$(match_locale_tag "$locale"); then
      print -r -- "$matched"
    else
      print -r -- en
    fi
    return 0
  fi

  local apple_langs=""
  if (( ${+DINGO_APPLE_LANGUAGES} )); then
    apple_langs=$DINGO_APPLE_LANGUAGES
  elif [[ -x /usr/bin/defaults ]]; then
    apple_langs=$(/usr/bin/defaults read -g AppleLanguages 2>/dev/null || true)
  fi

  local entry token matched
  for entry in ${(s:,:)${apple_langs//$'\n'/,}}; do
    token=${entry//[\(\)\",[:space:]]/}
    [[ -z "$token" ]] && continue
    if matched=$(match_locale_tag "$token"); then
      print -r -- "$matched"
      return 0
    fi
  done

  print -r -- en
}

admin_lang=$(detect_admin_lang)
if [[ "$admin_lang" == "zh-Hans" ]]; then
  msg_missing_server='请将 admin.command 和 dingo-server 放在同一目录。'
  msg_token='本次管理令牌'
  msg_bg_token='后台运行请设置 DINGO_ADMIN_TOKEN。'
  msg_url='Dingo 管理台  http://127.0.0.1:18787/admin/'
  msg_hint='按 Control-C 停止服务。重启后账号、配置和统计会保留。'
else
  msg_missing_server='Place admin.command and dingo-server in the same folder.'
  msg_token='Session admin token'
  msg_bg_token='Set DINGO_ADMIN_TOKEN when running in the background.'
  msg_url='Dingo Admin  http://127.0.0.1:18787/admin/'
  msg_hint='Press Control-C to stop. Accounts, configs, and stats are kept across restarts.'
fi

here=${0:A:h}
data_dir=${DINGO_SERVER_DATA_DIR:-"$HOME/Library/Application Support/Dingo Control"}
server="$here/dingo-server"
if [[ ! -x "$server" ]]; then
  manifest="$here/../server/Cargo.toml"
  if [[ ! -f "$manifest" ]]; then
    print -u2 -r -- "$msg_missing_server"
    exit 1
  fi
  export PATH="$HOME/.cargo/bin:$PATH"
  for extra_bin in "$HOME/Library/pnpm" "$HOME/.local/share/pnpm" /opt/homebrew/bin /usr/local/bin; do
    [[ -d "$extra_bin" && ":$PATH:" != *":$extra_bin:"* ]] && PATH="$PATH:$extra_bin"
  done
  unset LIBRARY_PATH CPATH
  cargo build --locked --release --manifest-path "$manifest" --target-dir "$here/../server/target"
  server="$here/../server/target/release/dingo-server"
fi

mkdir -p "$data_dir"
if [[ -z ${DINGO_ADMIN_TOKEN:-} ]]; then
  export DINGO_ADMIN_TOKEN
  DINGO_ADMIN_TOKEN="$(/usr/bin/openssl rand -hex 32)"
  if [[ -t 1 ]]; then
    print -r -- "$msg_token  $DINGO_ADMIN_TOKEN"
  else
    print -u2 -r -- "$msg_bg_token"
    exit 1
  fi
fi
print -r -- "$msg_url"
print -r -- "$msg_hint"
exec "$server" --data-dir "$data_dir" serve --bind 127.0.0.1:18787
