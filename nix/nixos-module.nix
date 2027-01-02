# NixOS system module: runs CLIProxyAPI inside an isolated systemd-nspawn
# container together with its own dedicated Tailscale instance, built on top of
# `extra-tailscale.nixosModules.primitive` (`services.tailscaleContainers`).
#
# Network & security boundary:
# - The host never receives the `cliproxyapi` binary (or `extra-tailscale` CLI)
#   on PATH; only `cliproxyman` (with Bash autocompletion) is installed.
# - The container runs in a private network namespace with its own `tailscaled`
#   and `tailscale0` device that only CLIProxyAPI can use.
# - Agent APIs and the management UI listen strictly on container `127.0.0.1`
#   and are bridged ONLY to host `127.0.0.1:<hostPort>` via a Unix socket; they
#   are never exposed over Tailscale or any extra interface.
# - Peer-to-peer traffic (and 6-digit SAS Tailscale pairing) listens on a
#   separate dedicated port (`peerPort`, default 8318) bound ONLY to `tailscale0`
#   and any explicitly configured `extraPeerInterfaces`.
# - By default (`allowedUsers = []`, `allowedGroups = []`), only root (`sudo`)
#   can run `cliproxyman` privileged operations or read secrets.
{
  self,
  extra-tailscale,
}:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.cliproxyapi-container;
  bridgeHostDir = "/run/cliproxyapi-container-${cfg.containerName}";
  bridgeContainerDir = "/run/cliproxyapi-bridge";
  handoffSocket = "/run/cliproxyapi/handoff.sock";
  cliArgs = lib.escapeShellArgs (
    [
      "-config"
      "/var/lib/cliproxyapi/config.yaml"
    ]
    ++ cfg.extraArgs
  );
  # NixOS-deployed agy versions (container harness and/or host programs.agy).
  # Each package is already checked against programs.agy.supportedVersions by
  # NixOS assertions.
  agyRelayVersions = lib.unique (
    lib.optional cfg.harnesses.agy.enable (lib.getVersion cfg.harnesses.agy.package)
    ++ lib.optional (config.programs ? agy && config.programs.agy.enable) (
      lib.getVersion config.programs.agy.package
    )
  );

  # If config.yaml pins a non-empty supported-client-versions list (for example
  # migrated from an older setup), ensure the NixOS-deployed agy version(s) are
  # listed before agy-namespace switches or cliproxyapi reloads, without
  # weakening the version gate for unlisted clients and without creating the
  # key when omitted or empty (which uses DefaultAntigravityRelayClientVersions).
  syncAgyVersionsScript = pkgs.writeShellApplication {
    name = "cliproxyapi-sync-agy-versions";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.yq-go
    ];
    text = ''
      cfg_file="$1"
      wait_reload="''${2:-}"
      [ -f "$cfg_file" ] || exit 0

      versions=(${lib.escapeShellArgs agyRelayVersions})
      if [ "''${#versions[@]}" -eq 0 ]; then
        exit 0
      fi

      check_expr='
        ((.oauth.providers.antigravity.relay."supported-client-versions" | if tag == "!!seq" and length > 0 then all_c((. | tostring) != strenv(VER)) else false end)
         or
         (.antigravity.relay."supported-client-versions" | if tag == "!!seq" and length > 0 then all_c((. | tostring) != strenv(VER)) else false end))
      '
      update_expr='
        (if (.oauth.providers.antigravity.relay."supported-client-versions" | if tag == "!!seq" and length > 0 then all_c((. | tostring) != strenv(VER)) else false end)
         then .oauth.providers.antigravity.relay."supported-client-versions" += [(strenv(VER) | . style="double")]
         else . end)
        | (if (.antigravity.relay."supported-client-versions" | if tag == "!!seq" and length > 0 then all_c((. | tostring) != strenv(VER)) else false end)
           then .antigravity.relay."supported-client-versions" += [(strenv(VER) | . style="double")]
           else . end)
      '

      missing=()
      for ver in "''${versions[@]}"; do
        if [ "$(VER="$ver" yq eval "$check_expr" "$cfg_file")" = "true" ]; then
          missing+=("$ver")
        fi
      done
      if [ "''${#missing[@]}" -eq 0 ]; then
        exit 0
      fi

      umask 077
      dir="$(dirname "$cfg_file")"
      tmp="$dir/.config.yaml.agy-sync.$$"
      cleanup() {
        if [ -e "$tmp" ]; then
          unlink "$tmp" || true
        fi
      }
      trap cleanup EXIT

      cp -p "$cfg_file" "$tmp"
      for ver in "''${missing[@]}"; do
        VER="$ver" yq -i "$update_expr" "$tmp"
      done
      yq eval '.' "$tmp" >/dev/null
      [ -s "$tmp" ]
      chmod --reference="$cfg_file" "$tmp"
      chown --reference="$cfg_file" "$tmp"
      mv -f "$tmp" "$cfg_file"
      trap - EXIT

      if [ "$wait_reload" = "--wait" ]; then
        sleep 0.3
      fi
    '';
  };

  # Seed oauth.remote-handoff into an existing config.yaml when absent so
  # pre-existing container deployments enable the isolated 404-default remote
  # OAuth listener on seamless reload without overwriting user customizations.
  syncRemoteOAuthScript = pkgs.writeShellApplication {
    name = "cliproxyapi-sync-remote-oauth";
    runtimeInputs = [
      pkgs.coreutils
      pkgs.yq-go
    ];
    text = ''
      cfg_file="$1"
      [ -f "$cfg_file" ] || exit 0

      has_cfg="$(yq eval '((.oauth."remote-handoff" // null) != null) or ((."remote-oauth" // null) != null)' "$cfg_file")"
      if [ "$has_cfg" = "true" ]; then
        exit 0
      fi

      umask 077
      dir="$(dirname "$cfg_file")"
      tmp="$dir/.config.yaml.remote-oauth-sync.$$"
      cleanup() {
        if [ -e "$tmp" ]; then
          unlink "$tmp" || true
        fi
      }
      trap cleanup EXIT

      cp -p "$cfg_file" "$tmp"
      LISTEN=${lib.escapeShellArg "127.0.0.1:${toString cfg.remoteOAuth.port}"} \
      FUNNEL=${lib.escapeShellArg (lib.boolToString cfg.remoteOAuth.tailscaleFunnel)} \
      FUNNEL_PORT=${toString cfg.remoteOAuth.funnelPort} \
      PUBLIC_BASE_URL=${lib.escapeShellArg cfg.remoteOAuth.publicBaseUrl} \
      yq -i '
        .oauth."remote-handoff".enabled = true
        | .oauth."remote-handoff".listen = (strenv(LISTEN) | . style="double")
        | .oauth."remote-handoff"."tailscale-funnel" = (strenv(FUNNEL) == "true")
        | .oauth."remote-handoff"."tailscale-funnel-port" = (strenv(FUNNEL_PORT) | to_number)
        | (if strenv(PUBLIC_BASE_URL) != "" then .oauth."remote-handoff"."public-base-url" = (strenv(PUBLIC_BASE_URL) | . style="double") else . end)
      ' "$tmp"
      yq eval '.' "$tmp" >/dev/null
      [ -s "$tmp" ]
      chmod --reference="$cfg_file" "$tmp"
      chown --reference="$cfg_file" "$tmp"
      mv -f "$tmp" "$cfg_file"
      trap - EXIT
    '';
  };

  # ExecReload inside the container. Exit code 3 means nothing was listening on
  # handoff.sock (for example, the first switch from a pre-handoff container
  # build); fall back to restarting cliproxyapi.service in place.
  reloadScript = pkgs.writeShellScript "cliproxyapi-container-reload" ''
    ${lib.optionalString (agyRelayVersions != [ ]) ''
      ${lib.getExe syncAgyVersionsScript} /var/lib/cliproxyapi/config.yaml
    ''}
    ${lib.optionalString cfg.remoteOAuth.enable ''
      ${lib.getExe syncRemoteOAuthScript} /var/lib/cliproxyapi/config.yaml
    ''}
    ${lib.getExe cfg.package} ${cliArgs} -upgrade
    rc=$?
    if [ "$rc" -eq 3 ]; then
      exec ${pkgs.systemd}/bin/systemctl restart --no-block cliproxyapi.service
    fi
    exit "$rc"
  '';
  harnessPackages =
    lib.optional cfg.harnesses.codex.enable cfg.harnesses.codex.package
    ++ lib.optional cfg.harnesses.claude.enable cfg.harnesses.claude.package;
  peerInterfaces = lib.unique (
    [ "tailscale0" ] ++ cfg.extraPeerInterfaces ++ (map (iface: "mv-${iface}") cfg.extraMacvlans)
  );

  cliProxyMan = import ./cliproxyman.nix {
    inherit pkgs lib;
    inherit (cfg)
      containerName
      hostPort
      peerPort
      stateDir
      allowedUsers
      allowedGroups
      ;
    remoteOAuthPort = if cfg.remoteOAuth.enable then cfg.remoteOAuth.port else 0;
    remoteOAuthFunnelPort = if cfg.remoteOAuth.enable && cfg.remoteOAuth.tailscaleFunnel then cfg.remoteOAuth.funnelPort else 0;
    logDir = if cfg.logMirror.enable then cfg.logMirror.dir else "";
    cliProxyPackage = cfg.package;
  };

  initScript = pkgs.writeShellScript "cliproxyapi-container-init" ''
    set -euo pipefail
    state="/var/lib/cliproxyapi"
    secrets="$state/secrets"
    cfg_file="$state/config.yaml"

    mkdir -p "$state/auths" "$secrets"
    chmod 700 "$secrets"

    if [ ! -f "$secrets/management-key" ]; then
      umask 077
      ${pkgs.openssl}/bin/openssl rand -hex 32 > "$secrets/management-key"
    fi
    if [ ! -f "$secrets/api-key" ]; then
      umask 077
      ${pkgs.openssl}/bin/openssl rand -hex 32 > "$secrets/api-key"
    fi
    if [ ! -f "$secrets/relay-token" ]; then
      umask 077
      ${pkgs.openssl}/bin/openssl rand -hex 32 > "$secrets/relay-token"
    fi

    if [ ! -f "$cfg_file" ]; then
      umask 077
      mgmt_key="$(tr -d '\r\n' < "$secrets/management-key")"
      api_key="$(tr -d '\r\n' < "$secrets/api-key")"
      relay_tok="$(tr -d '\r\n' < "$secrets/relay-token")"
      cat > "$cfg_file" <<EOF
config-version: 8

server:
  host: "127.0.0.1"
  port: ${toString cfg.hostPort}

management:
  allow-remote: false
  secret-key: "$mgmt_key"
${lib.optionalString (cfg.managementPanel != null) "  disable-auto-update-panel: true\n"}
access:
  api-keys:
    - "$api_key"

oauth:
  auth-dir: "/var/lib/cliproxyapi/auths"
${lib.optionalString cfg.remoteOAuth.enable ''
  remote-handoff:
    enabled: true
    listen: "127.0.0.1:${toString cfg.remoteOAuth.port}"
    tailscale-funnel: ${lib.boolToString cfg.remoteOAuth.tailscaleFunnel}
    tailscale-funnel-port: ${toString cfg.remoteOAuth.funnelPort}
${lib.optionalString (cfg.remoteOAuth.publicBaseUrl != "") "    public-base-url: \"${cfg.remoteOAuth.publicBaseUrl}\"\n"}''}  providers:
    antigravity:
      relay:
        enabled: true
        block-other-clients: true
        client-tokens:
          - "$relay_tok"

peers:
  listen-port: ${toString cfg.peerPort}
  listen-interfaces: ${builtins.toJSON peerInterfaces}
  tailscale:
    enabled: true
    socket: "/var/run/tailscale/tailscaled.sock"
    peer-port: ${toString cfg.peerPort}
${lib.optionalString (cfg.defaultExposeProviders != [ ]) "    default-expose-providers: ${builtins.toJSON cfg.defaultExposeProviders}\n"}
${cfg.extraConfig}
EOF
    fi
${lib.optionalString (agyRelayVersions != [ ]) ''
    ${lib.getExe syncAgyVersionsScript} "$cfg_file"
''}
${lib.optionalString cfg.remoteOAuth.enable ''
    ${lib.getExe syncRemoteOAuthScript} "$cfg_file"
''}
  '';

  sudoRules =
    (map (user: {
      users = [ user ];
      commands = [
        {
          command = lib.getExe cliProxyMan.helper;
          options = [ "NOPASSWD" ];
        }
      ];
    }) cfg.allowedUsers)
    ++ (map (group: {
      groups = [ group ];
      commands = [
        {
          command = lib.getExe cliProxyMan.helper;
          options = [ "NOPASSWD" ];
        }
      ];
    }) cfg.allowedGroups);
in
{
  imports = [ extra-tailscale.nixosModules.primitive ];

  options.services.cliproxyapi-container = {
    enable = lib.mkEnableOption "isolated CLIProxyAPI systemd-nspawn container with dedicated Tailscale";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.cliproxyapi;
      defaultText = lib.literalExpression "the fork's cliproxyapi package";
      description = "CLIProxyAPI package installed strictly inside the container (not on host PATH).";
    };

    managementPanel = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional management panel package (directory containing management.html) mounted read-only into the container.";
    };

    containerName = lib.mkOption {
      type = lib.types.str;
      default = "cliproxyapi";
      description = "Name of the systemd-nspawn container (keep <= 11 chars for veth naming).";
    };

    hostPort = lib.mkOption {
      type = lib.types.port;
      default = 8317;
      description = "Host localhost port (127.0.0.1 only) forwarded into the container's CLIProxyAPI.";
    };

    peerPort = lib.mkOption {
      type = lib.types.port;
      default = 8318;
      description = "Dedicated peer-to-peer port listening only on Tailscale and extraPeerInterfaces inside the container.";
    };

    remoteOAuth = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Enable the isolated loopback HTTP listener and optional Tailscale Funnel
          route for async remote OAuth handoff invites. The listener answers HTTP 404
          to every path except active invite UUIDs and never mounts management, API,
          or peer endpoints.
        '';
      };

      port = lib.mkOption {
        type = lib.types.port;
        default = 8319;
        description = "Loopback-only TCP port inside the container for the isolated remote OAuth listener.";
      };

      tailscaleFunnel = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Automatically configure Tailscale Funnel on funnelPort via tailscaled LocalAPI to proxy HTTPS traffic to 127.0.0.1:<port>.";
      };

      funnelPort = lib.mkOption {
        type = lib.types.enum [
          443
          8443
          10000
        ];
        default = 443;
        description = "Public HTTPS port served by Tailscale Funnel inside the container (443, 8443, or 10000).";
      };

      publicBaseUrl = lib.mkOption {
        type = lib.types.str;
        default = "";
        description = "Optional public base URL override for remote OAuth links (derived automatically from Tailscale MagicDNS when empty).";
      };
    };

    hostAddress = lib.mkOption {
      type = lib.types.str;
      default = "10.233.71.1";
      description = "Host side IPv4 address of the container's private veth link.";
    };

    localAddress = lib.mkOption {
      type = lib.types.str;
      default = "10.233.71.2";
      description = "Container side IPv4 address of the private veth link.";
    };

    extraPeerInterfaces = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional host network interfaces passed into the container for peer-to-peer listening alongside tailscale0.";
    };

    extraMacvlans = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional macvlan interfaces passed into the container.";
    };

    allowedUsers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Host users permitted to run cliproxyman privileged actions and read secrets without full sudo. Defaults to empty (root/sudo only).";
    };

    allowedGroups = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Host groups permitted to run cliproxyman privileged actions and read secrets without full sudo. Defaults to empty (root/sudo only).";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/cliproxyapi-container";
      description = "Persistent host directory holding container config, auths, and root-only secrets.";
    };

    logMirror = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = cfg.allowedUsers != [ ] || cfg.allowedGroups != [ ];
        defaultText = lib.literalExpression "config.services.cliproxyapi-container.allowedUsers != [ ] || config.services.cliproxyapi-container.allowedGroups != [ ]";
        description = ''
          Mirror the container's systemd journal into a host directory readable
          via POSIX ACLs by allowedUsers and allowedGroups without sudo or
          host-wide systemd-journal access. Runs as a separate host service so
          enabling it never restarts the container.
        '';
      };

      dir = lib.mkOption {
        type = lib.types.str;
        default =
          if cfg.containerName == "cliproxyapi" then
            "/var/log/cliproxyapi"
          else
            "/var/log/cliproxyapi-${cfg.containerName}";
        defaultText = lib.literalExpression ''"/var/log/cliproxyapi" (or "/var/log/cliproxyapi-<containerName>")'';
        description = "Host directory holding the read-only mirrored container journal files.";
      };

      maxUse = lib.mkOption {
        type = lib.types.str;
        default = "256M";
        description = "Maximum disk space used by the mirrored container journal.";
      };

      maxFileSize = lib.mkOption {
        type = lib.types.str;
        default = "32M";
        description = "Maximum size of each individual mirrored journal file before rotation.";
      };

      maxFiles = lib.mkOption {
        type = lib.types.ints.positive;
        default = 16;
        description = "Maximum number of rotated mirrored journal files to keep.";
      };

      initialLookback = lib.mkOption {
        type = lib.types.str;
        default = "7 days ago";
        description = "Initial journalctl --since lookback when seeding a fresh mirror with no saved cursor.";
      };
    };

    tailscaleStateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/cliproxyapi-container/tailscale";
      description = "Persistent host directory holding the container's independent Tailscale state.";
    };

    defaultExposeProviders = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Default provider names exposed on newly paired Tailscale peers (empty exposes all local providers).";
    };

    enableNat = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable host NAT for the container's veth interface so the container can reach upstream APIs and Tailscale.";
    };

    extraConfig = lib.mkOption {
      type = lib.types.lines;
      default = "";
      description = "Extra top-level YAML appended when initializing config.yaml on first boot.";
    };

    seamlessUpgrade = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Reload the container and hand the running CLIProxyAPI process to the
        new build on switch instead of restarting the container or service, so
        active connections and streams are not interrupted.
      '';
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Extra command-line arguments passed to cliproxyapi inside the container.";
    };

    environment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = "Extra environment variables for cliproxyapi.service inside the container.";
    };

    goMemLimit = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = "768MiB";
      example = "512MiB";
      description = ''
        Soft Go memory limit (GOMEMLIMIT) passed to cliproxyapi.service inside the
        container so Go scavenges idle heap spans after burst spikes instead of
        retaining 2.2x peak heap. Set to null to disable GOMEMLIMIT. Explicit
        GOMEMLIMIT in services.cliproxyapi-container.environment overrides this option.
      '';
    };

    # External CLIs that CLIProxyAPI features run inside the container
    # (routing.codex-weekly-starter, routing.gemini-weekly-starter,
    # routing.agy-3p-weekly-starter, routing.agy-usage-polling). None is
    # installed unless enabled. Package defaults come from the host's pkgs, so
    # a host overlay that replaces pkgs.codex, pkgs.claude-code or
    # pkgs.antigravity-cli is picked up automatically.
    harnesses = {
      codex = {
        enable = lib.mkEnableOption "the Codex CLI inside the container (codex weekly starter)";
        package = lib.mkPackageOption pkgs "codex" { };
      };
      claude = {
        enable = lib.mkEnableOption "the Claude Code CLI inside the container";
        package = lib.mkPackageOption pkgs "claude-code" { };
      };
      agy = {
        enable = lib.mkEnableOption "the sandboxed Antigravity CLI (agy-namespace) inside the container (agy usage polling and weekly starters)";
        package = lib.mkPackageOption pkgs "antigravity-cli" { };
        supportedVersions = lib.mkOption {
          type = lib.types.nullOr (lib.types.listOf lib.types.str);
          default = null;
          description = "Overrides programs.agy.supportedVersions inside the container; null keeps the agy module's default.";
        };
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.hostPort != cfg.peerPort;
        message = "services.cliproxyapi-container.hostPort and peerPort must be distinct ports.";
      }
      {
        assertion =
          (!cfg.remoteOAuth.enable)
          || (cfg.remoteOAuth.port != cfg.hostPort && cfg.remoteOAuth.port != cfg.peerPort);
        message = "services.cliproxyapi-container.remoteOAuth.port must be distinct from hostPort and peerPort.";
      }
      {
        assertion =
          !(cfg.remoteOAuth.enable && cfg.remoteOAuth.tailscaleFunnel)
          || (cfg.remoteOAuth.funnelPort != cfg.peerPort);
        message = "services.cliproxyapi-container.remoteOAuth.funnelPort must be distinct from peerPort.";
      }
      {
        assertion = builtins.stringLength cfg.containerName <= 11;
        message = "services.cliproxyapi-container.containerName must be <= 11 characters for Linux veth naming.";
      }
    ];

    # Install ONLY cliproxyman (with Bash autocompletion) on the host, NOT cliproxyapi.
    environment.systemPackages = [ cliProxyMan.package ];
    programs.bash.completion.enable = lib.mkDefault true;

    # Grant scoped NOPASSWD access to the immutable helper ONLY for configured allowedUsers/allowedGroups.
    security.sudo.extraRules = lib.mkIf (sudoRules != [ ]) sudoRules;

    # Sync NixOS-deployed agy versions into an explicit supported-client-versions
    # list during activation (before suid-sgid-wrappers.service updates
    # /run/wrappers/bin/agy-namespace and before container@cliproxyapi reloads),
    # so a running proxy hot-reloads config.yaml before host clients start
    # calling the new agy.
    system.activationScripts.cliproxyapiAgyVersions = lib.mkIf (agyRelayVersions != [ ]) {
      text = ''
        ${lib.getExe syncAgyVersionsScript} ${lib.escapeShellArg "${cfg.stateDir}/config.yaml"} --wait
      '';
    };

    system.activationScripts.cliproxyapiRemoteOAuth = lib.mkIf cfg.remoteOAuth.enable {
      text = ''
        ${lib.getExe syncRemoteOAuthScript} ${lib.escapeShellArg "${cfg.stateDir}/config.yaml"}
      '';
    };

    # Persistent host state directory (root-only). Tailscale state, Unix bridge
    # runtime directory, and optional logMirror directory/ACLs are managed by
    # services.tailscaleContainers.${cfg.containerName}.
    systemd.tmpfiles.rules = [
      "d ${cfg.stateDir} 0700 root root -"
    ];

    services.tailscaleContainers.${cfg.containerName} = {
      enable = true;
      containerName = cfg.containerName;
      inherit (cfg)
        hostAddress
        localAddress
        enableNat
        ;
      extraInterfaces = cfg.extraPeerInterfaces;
      extraMacvlans = cfg.extraMacvlans;
      reloadIfChanged = cfg.seamlessUpgrade;
      timeoutStartSec = if cfg.seamlessUpgrade then "4min" else "1min";
      tailscaleStateDir = cfg.tailscaleStateDir;
      tailscaleSocketDir = null;
      inherit bridgeHostDir bridgeContainerDir;
      useHostResolvConf = true;
      blockPrivateEgress = false;
      tailscale = {
        openFirewall = true;
        shieldsUp = false;
      };
      extraAllowedTCPPorts =
        [ cfg.peerPort ]
        ++ lib.optional (cfg.remoteOAuth.enable && cfg.remoteOAuth.tailscaleFunnel) cfg.remoteOAuth.funnelPort;
      exposeToHost = [
        {
          hostPort = cfg.hostPort;
          hostAddress = "127.0.0.1";
          targetAddress = "127.0.0.1";
          targetPort = cfg.hostPort;
          socketName = "api.sock";
          hostUnitName = "cliproxyapi-container-proxy-${cfg.containerName}";
          containerUnitName = "cliproxyapi-bridge";
          containerRequires = [ "cliproxyapi.service" ];
          containerAfter = [ "cliproxyapi.service" ];
        }
      ];
      logMirror = {
        inherit (cfg.logMirror)
          enable
          dir
          maxUse
          maxFileSize
          maxFiles
          initialLookback
          ;
        serviceName = "cliproxyapi-log-mirror-${cfg.containerName}";
        cursorFile = "${cfg.stateDir}/.journal-export-cursor";
        inherit (cfg) allowedUsers allowedGroups;
      };
      extraBindMounts."/var/lib/cliproxyapi" = {
        hostPath = cfg.stateDir;
        isReadOnly = false;
      };
      extraConfig =
        { pkgs, ... }:
        {
          imports = [ self.nixosModules.agy ];

          environment.systemPackages = [
            cfg.package
          ]
          ++ harnessPackages;

          # agy-namespace only: the proxy starts agy itself, so the interactive
          # `agy` wrapper is not installed.
          programs.agy = lib.mkIf cfg.harnesses.agy.enable (
            {
              enable = true;
              package = cfg.harnesses.agy.package;
              wrapper.enable = false;
            }
            // lib.optionalAttrs (cfg.harnesses.agy.supportedVersions != null) {
              inherit (cfg.harnesses.agy) supportedVersions;
            }
          );

          systemd.services.cliproxyapi = {
            description = "CLIProxyAPI (containerized)";
            after = [
              "network-online.target"
              "tailscaled.service"
            ];
            wants = [
              "network-online.target"
              "tailscaled.service"
            ];
            wantedBy = [ "multi-user.target" ];
            reloadIfChanged = cfg.seamlessUpgrade;
            # Service PATH does not include system packages; codex and claude
            # are looked up here, agy-namespace in /run/wrappers/bin.
            path = harnessPackages;
            environment =
              lib.optionalAttrs cfg.seamlessUpgrade {
                CLIPROXY_HANDOFF_SOCKET = handoffSocket;
              }
              // lib.optionalAttrs (cfg.goMemLimit != null && cfg.goMemLimit != "") {
                GOMEMLIMIT = cfg.goMemLimit;
              }
              // cfg.environment
              // lib.optionalAttrs (cfg.managementPanel != null) {
                MANAGEMENT_STATIC_PATH = "${cfg.managementPanel}";
              };
            serviceConfig = {
              ExecStartPre = "${initScript}";
              ExecStart = "${lib.getExe cfg.package} ${cliArgs}";
              WorkingDirectory = "/var/lib/cliproxyapi";
              LimitNOFILE = 524288;
              Restart = "on-failure";
              RestartSec = 5;
            }
            // lib.optionalAttrs cfg.seamlessUpgrade {
              # READY=1 once serving; the new process sends MAINPID= when it takes
              # over, which systemd accepts from any process of the unit.
              Type = "notify";
              NotifyAccess = "all";
              # The control socket (/run/cliproxyapi/handoff.sock).
              RuntimeDirectory = "cliproxyapi";
              ExecReload = "${reloadScript}";
              # The takeover waits for the new process to be ready.
              TimeoutSec = 180;
            };
          };
        };
    };
  };
}
