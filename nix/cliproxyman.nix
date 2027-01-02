# Builds cliproxyman (management CLI + Bash completion) and its root-only helper
# for the isolated CLIProxyAPI NixOS container appliance.
{
  pkgs,
  lib,
  containerName ? "cliproxyapi",
  hostPort ? 8317,
  peerPort ? 8318,
  remoteOAuthPort ? 8319,
  remoteOAuthFunnelPort ? 443,
  stateDir ? "/var/lib/cliproxyapi-container",
  logDir ? "",
  allowedUsers ? [ ],
  allowedGroups ? [ ],
  cliProxyPackage,
}:
let
  funnelStatusJq = ''
    def caps: ((.Self.Capabilities // []) + ((.Self.CapMap // {}) | keys));
    def has_funnel: (caps | any(. == "funnel" or startswith("funnel-ports") or (ascii_downcase | contains("/cap/funnel"))));
    "BackendState: \(.BackendState // "unknown")",
    "DNSName:      \((.Self.DNSName // "") | rtrimstr("."))",
    "NodeID:       \(.Self.ID // "")",
    "CertDomains:  \((.CertDomains // []) | join(", "))",
    "FunnelCap:    \(has_funnel)",
    (if (has_funnel | not) and ((.Self.ID // "") != "") then
      "EnableFunnel: https://login.tailscale.com/f/funnel?node=\(.Self.ID)"
    else empty end)
  '';
  funnelStatusJqFile = pkgs.writeText "cliproxyapi-funnel-status.jq" funnelStatusJq;

  helper = pkgs.writeShellApplication {
    name = "cliproxyman-helper";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.curl
      pkgs.gnugrep
      pkgs.jq
      pkgs.systemd
    ];
    text = ''
      set -euo pipefail

      if [ "$(id -u)" -ne 0 ]; then
        echo "cliproxyman-helper must run as root" >&2
        exit 1
      fi

      CONTAINER=${lib.escapeShellArg containerName}
      STATE_DIR=${lib.escapeShellArg stateDir}
      HOST_PORT=${toString hostPort}
      PEER_PORT=${toString peerPort}
      REMOTE_OAUTH_PORT=${toString remoteOAuthPort}
      REMOTE_OAUTH_FUNNEL_PORT=${toString remoteOAuthFunnelPort}

      container_exec() {
        if command -v nixos-container >/dev/null 2>&1; then
          exec nixos-container run "$CONTAINER" -- "$@"
        fi
        exec machinectl shell "root@$CONTAINER" "$@"
      }

      cmd="''${1:-}"
      shift || true

      case "$cmd" in
        join-tailscale)
          container_exec tailscale up "$@"
          ;;
        status)
          echo "=== Container ($CONTAINER) ==="
          systemctl is-active "container@$CONTAINER.service" || true
          echo ""
          echo "=== CLIProxyAPI (inside container) ==="
          nixos-container run "$CONTAINER" -- systemctl is-active cliproxyapi.service || true
          echo "Host localhost endpoint: http://127.0.0.1:$HOST_PORT"
          echo "Peer-to-peer port:       $PEER_PORT (Tailscale / configured peer interfaces only)"
          if [ "$REMOTE_OAUTH_PORT" -gt 0 ]; then
            if [ "$REMOTE_OAUTH_FUNNEL_PORT" -gt 0 ]; then
              echo "Remote OAuth port:       127.0.0.1:$REMOTE_OAUTH_PORT (404 default; Tailscale Funnel HTTPS :$REMOTE_OAUTH_FUNNEL_PORT)"
            else
              echo "Remote OAuth port:       127.0.0.1:$REMOTE_OAUTH_PORT (404 default; Funnel disabled)"
            fi
          fi
          if curl -fsS "http://127.0.0.1:$HOST_PORT/" >/dev/null 2>&1; then
            echo "Localhost health:        reachable"
          else
            echo "Localhost health:        unreachable"
          fi
          echo ""
          echo "=== Isolated Tailscale ($CONTAINER) ==="
          nixos-container run "$CONTAINER" -- tailscale status || true
          if [ "$REMOTE_OAUTH_FUNNEL_PORT" -gt 0 ]; then
            echo ""
            echo "=== Tailscale Funnel ($CONTAINER) ==="
            nixos-container run "$CONTAINER" -- tailscale funnel status || true
            ts_json="$(nixos-container run "$CONTAINER" -- tailscale status --json 2>/dev/null || true)"
            if [ -n "$ts_json" ]; then
              printf '%s\n' "$ts_json" | jq -r -f ${lib.escapeShellArg "${funnelStatusJqFile}"} || true
            fi
          fi
          ;;
        read-secret)
          kind="''${1:-}"
          case "$kind" in
            management) file="$STATE_DIR/secrets/management-key" ;;
            api|agent)  file="$STATE_DIR/secrets/api-key" ;;
            relay)      file="$STATE_DIR/secrets/relay-token" ;;
            *)
              echo "unknown secret kind: $kind" >&2
              exit 2
              ;;
          esac
          if [ ! -r "$file" ]; then
            echo "Secret file not found: $file (is container@$CONTAINER started?)" >&2
            exit 1
          fi
          tr -d '\r\n' < "$file"
          ;;
        login)
          provider="''${1:-}"
          shift || true
          case "$provider" in
            antigravity)  flag=-antigravity-login ;;
            claude)       flag=-claude-login ;;
            codex)        flag=-codex-login ;;
            codex-device) flag=-codex-device-login ;;
            *)
              echo "usage: cliproxyman login <antigravity|claude|codex|codex-device> [extra flags]" >&2
              exit 2
              ;;
          esac
          container_exec ${lib.getExe cliProxyPackage} -config /var/lib/cliproxyapi/config.yaml "$flag" "$@"
          ;;
        *)
          echo "unknown helper command: $cmd" >&2
          exit 2
          ;;
      esac
    '';
  };

  allowedUsersStr = lib.concatStringsSep " " (map lib.escapeShellArg allowedUsers);
  allowedGroupsStr = lib.concatStringsSep " " (map lib.escapeShellArg allowedGroups);

  cli = pkgs.writeShellApplication {
    name = "cliproxyman";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.gnused
      pkgs.jq
      pkgs.systemd
      pkgs.wl-clipboard
      pkgs.xclip
    ];
    text = ''
      set -euo pipefail

      HELPER=${lib.escapeShellArg (lib.getExe helper)}
      HOST_PORT=${toString hostPort}
      BASE_URL="http://127.0.0.1:$HOST_PORT"
      LOG_DIR=${lib.escapeShellArg logDir}
      ALLOWED_USERS=(${allowedUsersStr})
      ALLOWED_GROUPS=(${allowedGroupsStr})

      # Resolve the real user whose home directory and desktop session should be targeted
      # when invoked via sudo.
      TARGET_USER="''${SUDO_USER:-$(id -un)}"
      TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6 || printf '%s' "$HOME")"
      BACKUP_ROOT="$TARGET_HOME/.config/cliproxyman/backups"

      user_is_allowed() {
        if [ "$(id -u)" -eq 0 ]; then
          return 0
        fi
        local cur_user
        cur_user="$(id -un)"
        for u in "''${ALLOWED_USERS[@]}"; do
          if [ "$u" = "$cur_user" ]; then
            return 0
          fi
        done
        local grp
        for grp in $(id -Gn); do
          for g in "''${ALLOWED_GROUPS[@]}"; do
            if [ "$g" = "$grp" ]; then
              return 0
            fi
          done
        done
        return 1
      }

      run_helper() {
        if [ "$(id -u)" -eq 0 ]; then
          "$HELPER" "$@"
          return $?
        fi
        if user_is_allowed; then
          sudo -n "$HELPER" "$@"
          return $?
        fi
        echo "Permission denied: cliproxyman requires root (sudo) unless your user/group is listed in" >&2
        echo "services.cliproxyapi-container.allowedUsers or services.cliproxyapi-container.allowedGroups." >&2
        echo "Run: sudo cliproxyman $*" >&2
        exit 1
      }

      ensure_access() {
        if ! user_is_allowed; then
          echo "Permission denied: run with 'sudo cliproxyman ...' or configure allowedUsers/allowedGroups." >&2
          exit 1
        fi
      }

      has_wayland() {
        [ -n "''${WAYLAND_DISPLAY:-}" ]
      }

      has_x11() {
        [ -n "''${DISPLAY:-}" ]
      }

      copy_to_clipboard() {
        local value="$1"
        if has_wayland; then
          printf '%s' "$value" | wl-copy
          echo "Copied secret to Wayland clipboard."
          return 0
        fi
        if has_x11; then
          printf '%s' "$value" | xclip -selection clipboard
          echo "Copied secret to X11 clipboard."
          return 0
        fi
        echo "No Wayland or X11 display detected; cannot copy to clipboard." >&2
        return 1
      }

      deliver_secret() {
        local label="$1"
        local kind="$2"
        echo ""
        echo "Are you ready to receive the $label secret over the TTY?"
        local prompt_opts="[t] Print to TTY"
        local can_clip=0
        if has_wayland; then
          prompt_opts="$prompt_opts, [c] Copy to Wayland clipboard"
          can_clip=1
        elif has_x11; then
          prompt_opts="$prompt_opts, [c] Copy to X11 clipboard"
          can_clip=1
        fi
        prompt_opts="$prompt_opts, [n] Do not show"
        local choice=""
        read -r -p "Choose ($prompt_opts) [n]: " choice || choice="n"
        case "''${choice,,}" in
          t|tty|y|yes)
            local secret
            secret="$(run_helper read-secret "$kind")"
            printf '\n%s: %s\n' "$label" "$secret"
            ;;
          c|clip|clipboard)
            if [ "$can_clip" -ne 1 ]; then
              echo "Clipboard option is only available when a Wayland or X11 session is active." >&2
              return 1
            fi
            local secret
            secret="$(run_helper read-secret "$kind")"
            copy_to_clipboard "$secret"
            ;;
          ""|n|no|cancel)
            echo "Skipped displaying secret."
            ;;
          *)
            echo "Unrecognized choice '$choice'; skipped displaying secret."
            ;;
        esac
      }

      ask_yes_no() {
        local question="$1"
        local reply=""
        read -r -p "$question [y/N]: " reply || reply="n"
        case "''${reply,,}" in
          y|yes) return 0 ;;
          *) return 1 ;;
        esac
      }

      expand_targets() {
        if [ "$#" -eq 0 ]; then
          printf '%s\n' agy claude codex
          return 0
        fi
        local out=()
        local arg
        for arg in "$@"; do
          case "$arg" in
            all)
              out+=(agy claude codex)
              ;;
            agy|claude|codex)
              out+=("$arg")
              ;;
            *)
              echo "Unknown harness target: $arg (expected: all, agy, claude, codex)" >&2
              exit 2
              ;;
          esac
        done
        printf '%s\n' "''${out[@]}" | awk '!seen[$0]++'
      }

      fix_owner() {
        local path="$1"
        if [ "$(id -u)" -eq 0 ] && [ "$TARGET_USER" != "root" ]; then
          chown -R "$TARGET_USER:$(id -gn "$TARGET_USER")" "$path"
        fi
      }

      backup_file() {
        local harness="$1"
        local src="$2"
        local name="$3"
        local bdir="$BACKUP_ROOT/$harness"
        mkdir -p "$bdir"
        if [ -e "$src" ]; then
          cp -a "$src" "$bdir/$name.bak"
          printf 'existed\n' > "$bdir/$name.state"
        else
          printf 'created\n' > "$bdir/$name.state"
        fi
        fix_owner "$BACKUP_ROOT"
      }

      restore_file() {
        local harness="$1"
        local dst="$2"
        local name="$3"
        local bdir="$BACKUP_ROOT/$harness"
        if [ ! -f "$bdir/$name.state" ]; then
          echo "  No saved backup found for $dst"
          return 0
        fi
        local state
        state="$(cat "$bdir/$name.state")"
        if [ "$state" = "existed" ] && [ -e "$bdir/$name.bak" ]; then
          mkdir -p "$(dirname "$dst")"
          cp -a "$bdir/$name.bak" "$dst"
          fix_owner "$dst"
          echo "  Restored $dst"
        elif [ "$state" = "created" ]; then
          if [ -e "$dst" ]; then
            find "$(dirname "$dst")" -maxdepth 1 -name "$(basename "$dst")" -delete
            echo "  Removed file created by auto-configure: $dst"
          fi
        fi
      }

      auto_configure_claude() {
        local settings="$TARGET_HOME/.claude/settings.json"
        if ! ask_yes_no "Configure Claude Code ($settings) to use CLIProxy at $BASE_URL?"; then
          echo "Skipped Claude Code."
          return 0
        fi
        local api_key
        api_key="$(run_helper read-secret api)"
        backup_file claude "$settings" settings.json
        mkdir -p "$(dirname "$settings")"
        local tmp="$settings.cliproxyman.tmp"
        if [ -f "$settings" ]; then
          jq --arg url "$BASE_URL" --arg tok "$api_key" \
            '.env = ((.env // {}) + {"ANTHROPIC_BASE_URL": $url, "ANTHROPIC_AUTH_TOKEN": $tok})' \
            "$settings" > "$tmp"
        else
          jq -n --arg url "$BASE_URL" --arg tok "$api_key" \
            '{"env": {"ANTHROPIC_BASE_URL": $url, "ANTHROPIC_AUTH_TOKEN": $tok}}' > "$tmp"
        fi
        chmod 600 "$tmp"
        mv -f "$tmp" "$settings"
        fix_owner "$settings"
        echo "Configured Claude Code ($settings)."
      }

      auto_configure_codex() {
        local cfg_file="$TARGET_HOME/.codex/config.toml"
        local auth_file="$TARGET_HOME/.codex/auth.json"
        if ! ask_yes_no "Configure Codex ($cfg_file and $auth_file) to use CLIProxy at $BASE_URL/v1?"; then
          echo "Skipped Codex."
          return 0
        fi
        local api_key
        api_key="$(run_helper read-secret api)"
        backup_file codex "$cfg_file" config.toml
        backup_file codex "$auth_file" auth.json
        mkdir -p "$TARGET_HOME/.codex"

        local tmp_auth="$auth_file.cliproxyman.tmp"
        if [ -f "$auth_file" ]; then
          jq --arg tok "$api_key" '. + {"OPENAI_API_KEY": $tok}' "$auth_file" > "$tmp_auth"
        else
          jq -n --arg tok "$api_key" '{"OPENAI_API_KEY": $tok}' > "$tmp_auth"
        fi
        chmod 600 "$tmp_auth"
        mv -f "$tmp_auth" "$auth_file"
        fix_owner "$auth_file"

        local marker_begin="# BEGIN cliproxyman"
        local marker_end="# END cliproxyman"
        local tmp_cfg="$cfg_file.cliproxyman.tmp"
        if [ -f "$cfg_file" ]; then
          sed "/^$marker_begin$/,/^$marker_end$/d" "$cfg_file" > "$tmp_cfg"
        else
          : > "$tmp_cfg"
        fi
        cat >> "$tmp_cfg" <<EOF
$marker_begin
model_provider = "cliproxyapi"

[model_providers.cliproxyapi]
name = "CLIProxyAPI"
base_url = "$BASE_URL/v1"
wire_api = "responses"
$marker_end
EOF
        chmod 600 "$tmp_cfg"
        mv -f "$tmp_cfg" "$cfg_file"
        fix_owner "$cfg_file"
        echo "Configured Codex ($cfg_file, $auth_file)."
      }

      auto_configure_agy() {
        local tok_file="$TARGET_HOME/.config/cliproxyapi/agy-relay-token"
        if ! ask_yes_no "Configure Antigravity CLI relay token ($tok_file) for CLIProxy at $BASE_URL?"; then
          echo "Skipped Antigravity CLI (agy)."
          return 0
        fi
        local relay_tok
        relay_tok="$(run_helper read-secret relay)"
        backup_file agy "$tok_file" agy-relay-token
        mkdir -p "$(dirname "$tok_file")"
        (
          umask 077
          printf '%s\n' "$relay_tok" > "$tok_file.tmp"
          mv -f "$tok_file.tmp" "$tok_file"
        )
        fix_owner "$tok_file"
        echo "Wrote Antigravity relay token ($tok_file)."
        echo "Note: ensure your NixOS programs.agy wrapper points relayUrl to $BASE_URL."
      }

      restore_configure_harness() {
        local harness="$1"
        if ! ask_yes_no "Restore saved configuration backup for $harness?"; then
          echo "Skipped restoring $harness."
          return 0
        fi
        case "$harness" in
          claude)
            restore_file claude "$TARGET_HOME/.claude/settings.json" settings.json
            ;;
          codex)
            restore_file codex "$TARGET_HOME/.codex/config.toml" config.toml
            restore_file codex "$TARGET_HOME/.codex/auth.json" auth.json
            ;;
          agy)
            restore_file agy "$TARGET_HOME/.config/cliproxyapi/agy-relay-token" agy-relay-token
            ;;
        esac
      }

      guide_configure_harness() {
        local harness="$1"
        case "$harness" in
          claude)
            cat <<EOF

=== Claude Code Configuration Guide ===
File: ~/.claude/settings.json
Set inside "env":
  {
    "env": {
      "ANTHROPIC_BASE_URL": "$BASE_URL",
      "ANTHROPIC_AUTH_TOKEN": "<AGENT_API_KEY>"
    }
  }
EOF
            ;;
          codex)
            cat <<EOF

=== Codex Configuration Guide ===
1. File: ~/.codex/config.toml
   model_provider = "cliproxyapi"

   [model_providers.cliproxyapi]
   name = "CLIProxyAPI"
   base_url = "$BASE_URL/v1"
   wire_api = "responses"

2. File: ~/.codex/auth.json
   {
     "OPENAI_API_KEY": "<AGENT_API_KEY>"
   }
EOF
            ;;
          agy)
            cat <<EOF

=== Antigravity CLI (agy) Configuration Guide ===
1. Write the Antigravity relay token to ~/.config/cliproxyapi/agy-relay-token (mode 0600):
   <ANTIGRAVITY_RELAY_TOKEN>
2. Ensure the agy wrapper uses relayUrl = "$BASE_URL".
3. agy must run sandboxed. Setting CLOUD_CODE_URL / AICODE_ENDPOINT_URL /
   BAICODE_ENDPOINT_URL / USER_INFO_OVERRIDE_URL to $BASE_URL/agy/<uuid> redirects
   its Cloud Code, AICode and userinfo calls, but agy still sends telemetry to
   play.googleapis.com directly. Enable programs.agy from this flake's
   nixosModules.agy: it installs the agy wrapper and agy-namespace, which hides
   the direct Google hosts in a private mount namespace.
EOF
            ;;
        esac
      }

      usage() {
        cat <<EOF
cliproxyman - manage the isolated CLIProxyAPI container and local harness configs

Usage:
  cliproxyman join-tailscale [tailscale up args...]   Join the container's dedicated Tailscale instance
  cliproxyman status                                  Show container, CLIProxyAPI, and Tailscale status
  cliproxyman logs [journalctl args...]               Read mirrored container logs directly without sudo
  cliproxyman auto-configure [all|agy|claude|codex]   Interactively configure harnesses to use CLIProxy
  cliproxyman restore-configure [all|agy|claude|codex] Restore previous harness configurations
  cliproxyman guide-configure [all|agy|claude|codex]  Show manual setup steps and optionally deliver secrets
  cliproxyman secrets <management|api|agent|relay>    Interactively view or copy a CLIProxy secret
  cliproxyman login <antigravity|claude|codex|codex-device> Run OAuth login inside the container
EOF
      }

      cmd="''${1:-help}"
      shift || true

      # Accept "join tailscale" / "join -tailscale" aliases cleanly.
      if [ "$cmd" = "join" ] && { [ "''${1:-}" = "tailscale" ] || [ "''${1:-}" = "-tailscale" ] || [ "''${1:-}" = "Tailscale" ] || [ "''${1:-}" = "-Tailscale" ]; }; then
        cmd="join-tailscale"
        shift
      fi

      case "$cmd" in
        join-tailscale|join-Tailscale)
          run_helper join-tailscale "$@"
          ;;
        status)
          run_helper status
          ;;
        logs)
          if [ -z "$LOG_DIR" ] || [ ! -d "$LOG_DIR" ]; then
            echo "Container log mirror is not available at ''${LOG_DIR:-<unconfigured>}." >&2
            echo "Enable services.cliproxyapi-container.logMirror.enable and list your user in allowedUsers/allowedGroups." >&2
            exit 1
          fi
          if [ ! -r "$LOG_DIR" ]; then
            echo "Permission denied reading $LOG_DIR. Ensure your user/group is listed in allowedUsers/allowedGroups." >&2
            exit 1
          fi
          if [ "$#" -eq 0 ]; then
            exec journalctl -D "$LOG_DIR" -u cliproxyapi.service -n 100 --no-pager
          fi
          exec journalctl -D "$LOG_DIR" "$@"
          ;;
        auto-configure)
          ensure_access
          mapfile -t targets < <(expand_targets "$@")
          for h in "''${targets[@]}"; do
            "auto_configure_$h"
          done
          ;;
        restore-configure)
          ensure_access
          mapfile -t targets < <(expand_targets "$@")
          for h in "''${targets[@]}"; do
            restore_configure_harness "$h"
          done
          ;;
        guide-configure)
          ensure_access
          mapfile -t targets < <(expand_targets "$@")
          need_api=0
          need_relay=0
          for h in "''${targets[@]}"; do
            guide_configure_harness "$h"
            if [ "$h" = "claude" ] || [ "$h" = "codex" ]; then need_api=1; fi
            if [ "$h" = "agy" ]; then need_relay=1; fi
          done
          if [ "$need_api" -eq 1 ]; then
            deliver_secret "agent API key" api
          fi
          if [ "$need_relay" -eq 1 ]; then
            deliver_secret "Antigravity relay token" relay
          fi
          ;;
        secrets)
          ensure_access
          kind="''${1:-}"
          case "$kind" in
            management) deliver_secret "management panel" management ;;
            api|agent)  deliver_secret "agent API key" api ;;
            relay)      deliver_secret "Antigravity relay token" relay ;;
            *)
              echo "Usage: cliproxyman secrets <management|api|agent|relay>" >&2
              exit 2
              ;;
          esac
          ;;
        login)
          run_helper login "$@"
          ;;
        help|-h|--help)
          usage
          ;;
        *)
          echo "Unknown subcommand: $cmd" >&2
          usage >&2
          exit 2
          ;;
      esac
    '';
  };

  completionScript = pkgs.writeText "cliproxyman-bash-completion" ''
    _cliproxyman_completions() {
      local cur prev cmd
      COMPREPLY=()
      cur="''${COMP_WORDS[COMP_CWORD]}"
      prev="''${COMP_WORDS[COMP_CWORD-1]}"

      local subcommands="join-tailscale status logs auto-configure restore-configure guide-configure secrets login help"
      if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=( $(compgen -W "$subcommands" -- "$cur") )
        return 0
      fi

      cmd="''${COMP_WORDS[1]}"
      case "$cmd" in
        auto-configure|restore-configure|guide-configure)
          local candidates="all agy claude codex"
          local filtered=""
          local w used c
          for c in $candidates; do
            used=0
            for ((w=2; w<COMP_CWORD; w++)); do
              if [ "''${COMP_WORDS[w]}" = "$c" ] || [ "''${COMP_WORDS[w]}" = "all" ]; then
                used=1
                break
              fi
            done
            if [ "$used" -eq 0 ]; then
              filtered="$filtered $c"
            fi
          done
          COMPREPLY=( $(compgen -W "$filtered" -- "$cur") )
          return 0
          ;;
        secrets)
          if [ "$COMP_CWORD" -eq 2 ]; then
            COMPREPLY=( $(compgen -W "management api agent relay" -- "$cur") )
          fi
          return 0
          ;;
        login)
          if [ "$COMP_CWORD" -eq 2 ]; then
            COMPREPLY=( $(compgen -W "antigravity claude codex codex-device" -- "$cur") )
          fi
          return 0
          ;;
        join)
          if [ "$COMP_CWORD" -eq 2 ]; then
            COMPREPLY=( $(compgen -W "tailscale -tailscale" -- "$cur") )
          else
            COMPREPLY=( $(compgen -W "--auth-key= --hostname= --accept-dns=false --accept-routes --reset --qr" -- "$cur") )
          fi
          return 0
          ;;
        join-tailscale)
          COMPREPLY=( $(compgen -W "--auth-key= --hostname= --accept-dns=false --accept-routes --reset --qr" -- "$cur") )
          return 0
          ;;
        logs)
          COMPREPLY=( $(compgen -W "-u -n -f --since --until -p -g -o --no-pager cliproxyapi.service cliproxyapi-bridge.service tailscaled.service" -- "$cur") )
          return 0
          ;;
      esac
    }
    complete -F _cliproxyman_completions cliproxyman
  '';

  package = pkgs.symlinkJoin {
    name = "cliproxyman";
    paths = [ cli ];
    postBuild = ''
      mkdir -p $out/share/bash-completion/completions
      cp ${completionScript} $out/share/bash-completion/completions/cliproxyman
    '';
    meta.mainProgram = "cliproxyman";
  };
in
{
  inherit package helper;
}
