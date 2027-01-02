# NixOS module: Google's Antigravity CLI (`agy`) as a client of a
# CLIProxyAPI Antigravity relay (`oauth.providers.antigravity.relay`).
#
# The relay environment variables (CLOUD_CODE_URL, AICODE_ENDPOINT_URL,
# BAICODE_ENDPOINT_URL, USER_INFO_OVERRIDE_URL) redirect agy's Cloud Code,
# AICode and userinfo calls, but agy still sends telemetry to
# play.googleapis.com on its own. So agy has to run sandboxed:
#
# - `agy-namespace` (agy-namespace.c, a security.wrappers entry holding only
#   CAP_SYS_ADMIN) starts agy in a private mount namespace whose /etc/hosts
#   sends the direct Google hosts below to loopback, then drops every
#   capability before exec. CLIProxyAPI's weekly starters and agy usage
#   polling run agy only through this launcher
#   (`routing.harness.agy-command`, default `agy-namespace`).
# - The optional `agy` wrapper on PATH (`programs.agy.wrapper.enable`) is for
#   interactive use and T3 Code. Outside API-key mode it points agy at
#   `$relayUrl/agy/<uuid>`, writes a placeholder login carrying the relay
#   token (or bind-mounts it over a real Google login inside the namespace),
#   adds `--disable-telemetry` to `agy acp`, and starts agy-namespace.
#
# Every agy version calls Google in its own way, so the module only accepts
# package versions listed in `supportedVersions`; a new version fails
# evaluation until its direct hosts and the relay's
# `supported-client-versions` have been checked.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.agy;

  # Direct Google hosts blocked in agy-namespace so agy never bypasses the
  # relay or phones home to telemetry/auto-update endpoints.
  directHosts = [
    "play.googleapis.com"
    "aicode.googleapis.com"
    "agentaicode.googleapis.com"
    "businessaicode.googleapis.com"
    "daily-cloudcode-pa.googleapis.com"
    "cloudcode-pa.googleapis.com"
    "autopush-aicode.sandbox.googleapis.com"
    "agentautopush-aicode.sandbox.googleapis.com"
    "handshake-aicode.sandbox.googleapis.com"
    "autopush-cloudcode-pa.sandbox.googleapis.com"
    "jetski-webchannel.googleapis.com"
    "aicode-webchannel.googleapis.com"
    "antigravity-cli-auto-updater-974169037036.us-central1.run.app"
  ]
  ++ cfg.extraBlockedHosts;

  # /etc/hosts as NixOS builds it, plus those hosts on loopback.
  hosts = pkgs.concatText "agy-hosts" (
    config.networking.hostFiles
    ++ [
      (pkgs.writeText "agy-direct-hosts" (
        ''

          # agy-namespace: agy reaches these Google hosts only through the relay.
        ''
        + lib.concatMapStrings (host: "127.0.0.1 ${host}\n::1 ${host}\n") directHosts
      ))
    ]
  );

  launcher = pkgs.runCommandCC "agy-namespace" { } ''
    mkdir -p $out/bin
    $CC -O2 -Wall -Wextra -Werror \
      -DAGY_PROGRAM='"${lib.getExe' cfg.package "agy"}"' \
      -DAGY_HOSTS='"${hosts}"' \
      -DAGY_EMPTY_DIR='"${pkgs.emptyDirectory}"' \
      -o $out/bin/agy-namespace ${./agy-namespace.c}
  '';

  wrapper = pkgs.writeShellApplication {
    name = "agy";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnugrep
    ];
    text = ''
      unset AGY_PLACEHOLDER_SRC AGY_PLACEHOLDER_DST
      relay=${lib.escapeShellArg cfg.relayUrl}
      token_file="${cfg.tokenFile}"
      target_model="''${AGY_RELAY_TARGET_MODEL-}"
      target_account="''${AGY_RELAY_PREFERRED_ACCOUNT:-''${AGY_RELAY_ACCOUNT:-''${AGY_RELAY_PIN_ACCOUNT-}}}"
      target_instance="''${AGY_RELAY_INSTANCE-}"
      unset AGY_RELAY_TARGET_MODEL AGY_RELAY_PREFERRED_ACCOUNT AGY_RELAY_ACCOUNT AGY_RELAY_PIN_ACCOUNT AGY_RELAY_INSTANCE

      # The data folder this agy will use: --gemini-dir (or GEMINI_HOME,
      # default ~/.gemini) joined with --app-data-dir (default antigravity-cli).
      gemini_dir="''${GEMINI_HOME:-.gemini}"
      app_dir=antigravity-cli
      prev=""
      for arg in "$@"; do
        case "$prev" in
          --gemini-dir | -gemini-dir | --gemini_dir | -gemini_dir) gemini_dir=$arg ;;
          --app-data-dir | -app-data-dir | --app_data_dir | -app_data_dir) app_dir=$arg ;;
          --model | -model | -m) [ -n "$target_model" ] || target_model=$arg ;;
        esac
        case "$arg" in
          --gemini-dir=* | -gemini-dir=* | --gemini_dir=* | -gemini_dir=*) gemini_dir=''${arg#*=} ;;
          --app-data-dir=* | -app-data-dir=* | --app_data_dir=* | -app_data_dir=*) app_dir=''${arg#*=} ;;
          --model=* | -model=* | -m=*) [ -n "$target_model" ] || target_model=''${arg#*=} ;;
        esac
        prev=$arg
      done
      case "$gemini_dir" in /*) ;; *) gemini_dir="$HOME/$gemini_dir" ;; esac
      case "$app_dir" in /*) data_dir=$app_dir ;; *) data_dir="$gemini_dir/$app_dir" ;; esac

      # API-key and gateway modes (GEMINI_API_KEY, AGY_LLM_GATEWAY_URL, or
      # "gemini-api-key" in settings.json) bypass Google-account relay
      # injection while still running inside agy-namespace with telemetry
      # disabled.
      api_key_mode=0
      if [ -n "''${GEMINI_API_KEY-}" ] || [ -n "''${AGY_LLM_GATEWAY_URL-}" ] || grep -q -E '"type"[[:space:]]*:[[:space:]]*"gemini-api-key"' "$data_dir/settings.json" 2>/dev/null; then
        api_key_mode=1
      fi
      if [ -n "''${AGY_LLM_GATEWAY_URL-}" ]; then
        unset CLOUD_CODE_URL AICODE_ENDPOINT_URL BAICODE_ENDPOINT_URL USER_INFO_OVERRIDE_URL
      fi

      # The placeholder login. agy accepts it as signed in, never refreshes
      # it (expiry 2099), skips direct www.googleapis.com userinfo calls when
      # id_token_email is set, and authenticates to the relay with the relay
      # token. A neutral refresh_token avoids identifying the proxy if a future
      # client ever attempts a refresh; legacy placeholder files are upgraded.
      login="$data_dir/antigravity-oauth-token"
      placeholder='"refresh_token":"placeholder-local-session"'
      legacy_placeholder='"refresh_token":"managed-by-cliproxyapi"'
      if [ "$api_key_mode" = 0 ]; then
        if [ -n "$target_instance" ] && [ "''${#target_instance}" -le 128 ] && [[ $target_instance =~ ^[A-Za-z0-9._-]+$ ]]; then
          instance=$target_instance
        else
          instance=$(cat /proc/sys/kernel/random/uuid)
        fi
        relay_instance="$relay/agy/$instance"
        if [ -n "$target_account" ] && [ "''${#target_account}" -le 256 ] && [[ $target_account != *".."* ]] && [[ $target_account =~ ^[A-Za-z0-9._@+:-]+$ ]]; then
          relay_instance="$relay_instance/account/$target_account"
        fi
        if [ -n "$target_model" ] && [ "''${#target_model}" -le 128 ] && [[ $target_model =~ ^[A-Za-z0-9._-]+$ ]]; then
          relay_instance="$relay_instance/model/$target_model"
        fi
        export CLOUD_CODE_URL="$relay_instance"
        export AICODE_ENDPOINT_URL="$relay_instance"
        export BAICODE_ENDPOINT_URL="$relay_instance"
        export USER_INFO_OVERRIDE_URL="$relay_instance/oauth2/v2/userinfo"
        export AGY_ACP_FORCE_FILE_STORAGE=1
        export AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1
      fi
      if [ "$api_key_mode" = 0 ] && [ -r "$token_file" ]; then
        token=$(tr -d '[:space:]' < "$token_file")
        if [[ $token =~ ^[A-Za-z0-9._~-]+$ ]]; then
          desired=$(printf '{"token":{"access_token":"%s","token_type":"Bearer",%s,"expiry":"2099-01-01T00:00:00Z","expires_in":0},"id_token_email":"account@local.invalid","auth_method":"consumer"}' \
            "$token" "$placeholder")
          if [ ! -e "$login" ] || grep -q "$placeholder" "$login" || grep -q "$legacy_placeholder" "$login"; then
            mkdir -p "$data_dir"
            if [ ! -r "$login" ] || [ "$(<"$login")" != "$desired" ]; then
              (
                umask 077
                printf '%s\n' "$desired" > "$login.$$"
                mv -f "$login.$$" "$login"
              )
            fi
          elif [ -f "$login" ] && [ ! -L "$login" ]; then
            # A real Google login is still on disk. Leave it untouched and
            # bind-mount a placeholder over it only inside this process's
            # private mount namespace.
            placeholder_dir=$(dirname "$token_file")
            placeholder_file="$placeholder_dir/agy-placeholder-login"
            mkdir -p "$placeholder_dir"
            if [ ! -r "$placeholder_file" ] || [ "$(<"$placeholder_file")" != "$desired" ]; then
              (
                umask 077
                printf '%s\n' "$desired" > "$placeholder_file.$$"
                mv -f "$placeholder_file.$$" "$placeholder_file"
              )
            fi
            export AGY_PLACEHOLDER_SRC="$placeholder_file"
            export AGY_PLACEHOLDER_DST="$login"
          fi
        fi
      fi

      # Nix manages the agy binary in the store; disable self-updates.
      export AGY_CLI_DISABLE_AUTO_UPDATE=1

      if [ "''${1-}" = acp ]; then
        shift
        case " $* " in
          *" --disable-telemetry "* | *" --disable_telemetry "* | *" -disable-telemetry "*) ;;
          *) set -- --disable-telemetry "$@" ;;
        esac
        set -- acp "$@"
      fi
      exec ${config.security.wrapperDir}/agy-namespace "$@"
    '';
  };
in
{
  options.programs.agy = {
    enable = lib.mkEnableOption "the sandboxed Antigravity CLI launcher (agy-namespace) for a CLIProxyAPI Antigravity relay";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.antigravity-cli;
      defaultText = lib.literalExpression "pkgs.antigravity-cli";
      description = "The Antigravity CLI package; agy-namespace starts its bin/agy.";
    };

    supportedVersions = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "1.5.31"
        "1.6.3"
        "1.6.4"
        "1.6.5"
      ];
      description = ''
        agy versions checked against the direct Google hosts blocked here and
        the relay's `supported-client-versions`. A package of another version
        fails evaluation.
      '';
    };

    extraBlockedHosts = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "More hosts sent to loopback inside agy-namespace.";
    };

    wrapper = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Install the `agy` wrapper on PATH for interactive use and T3 Code.
          CLIProxyAPI itself only needs agy-namespace, so a proxy-only host or
          container can turn this off.
        '';
      };
    };

    relayUrl = lib.mkOption {
      type = lib.types.str;
      default = "http://127.0.0.1:8317";
      description = "Base URL of the CLIProxyAPI instance whose Antigravity relay the `agy` wrapper uses.";
    };

    tokenFile = lib.mkOption {
      type = lib.types.str;
      default = "\${XDG_CONFIG_HOME:-$HOME/.config}/cliproxyapi/agy-relay-token";
      description = ''
        File holding the relay token (one of the proxy's
        `relay.client-tokens`) for the `agy` wrapper. Expanded by the shell at
        run time, so it is never copied into the Nix store.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.elem (lib.getVersion cfg.package) cfg.supportedVersions;
        message = ''
          programs.agy supports agy ${lib.concatStringsSep ", " cfg.supportedVersions}, but the package is agy ${lib.getVersion cfg.package}.
          A new agy may call Google hosts agy-namespace doesn't keep away, and the
          CLIProxyAPI relay refuses versions missing from its supported-client-versions.
          Check the new version against both, then add it to
          programs.agy.supportedVersions and the relay's supported-client-versions.
        '';
      }
    ];

    security.wrappers.agy-namespace = {
      source = "${launcher}/bin/agy-namespace";
      owner = "root";
      group = "root";
      capabilities = "cap_sys_admin+ep";
    };

    environment.systemPackages = lib.mkIf cfg.wrapper.enable [ wrapper ];
  };
}
