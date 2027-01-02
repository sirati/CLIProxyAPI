# NixOS system module: runs CLIProxyAPI inside an isolated systemd-nspawn
# container together with its own dedicated Tailscale instance.
#
# Network & security boundary:
# - The host never receives the `cliproxyapi` binary on PATH; only `cliproxyman`
#   (with Bash autocompletion) is installed on the host.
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
{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.cliproxyapi-container;
  bridgeHostDir = "/run/cliproxyapi-container-${cfg.containerName}";
  bridgeSocketHost = "${bridgeHostDir}/api.sock";
  bridgeContainerDir = "/run/cliproxyapi-bridge";
  bridgeSocketContainer = "${bridgeContainerDir}/api.sock";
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
  providers:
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
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.hostPort != cfg.peerPort;
        message = "services.cliproxyapi-container.hostPort and peerPort must be distinct ports.";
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

    # Persistent host state directories (root-only) and Unix bridge runtime directory.
    systemd.tmpfiles.rules = [
      "d ${cfg.stateDir} 0700 root root -"
      "d ${cfg.tailscaleStateDir} 0700 root root -"
      "d ${bridgeHostDir} 0755 root root -"
    ];

    # Provide internet egress for the container's private network namespace.
    networking.nat = lib.mkIf cfg.enableNat {
      enable = lib.mkDefault true;
      internalInterfaces = [ "ve-${cfg.containerName}" ];
    };

    # Host-side localhost-only TCP -> Unix socket bridge into the container.
    systemd.sockets."cliproxyapi-container-proxy-${cfg.containerName}" = {
      description = "Localhost socket bridge for CLIProxyAPI container (${cfg.containerName})";
      wantedBy = [ "sockets.target" ];
      listenStreams = [ "127.0.0.1:${toString cfg.hostPort}" ];
    };

    systemd.services."cliproxyapi-container-proxy-${cfg.containerName}" = {
      description = "Localhost proxy into CLIProxyAPI container (${cfg.containerName})";
      requires = [
        "cliproxyapi-container-proxy-${cfg.containerName}.socket"
        "container@${cfg.containerName}.service"
      ];
      after = [
        "cliproxyapi-container-proxy-${cfg.containerName}.socket"
        "container@${cfg.containerName}.service"
      ];
      serviceConfig = {
        ExecStart = "${pkgs.systemd}/lib/systemd/systemd-socket-proxyd ${bridgeSocketHost}";
        PrivateTmp = true;
        PrivateNetwork = false;
      };
    };

    # Isolated systemd-nspawn container with its own Tailscale instance and CLIProxyAPI.
    containers.${cfg.containerName} = {
      autoStart = true;
      privateNetwork = true;
      hostAddress = cfg.hostAddress;
      localAddress = cfg.localAddress;
      interfaces = cfg.extraPeerInterfaces;
      macvlans = cfg.extraMacvlans;
      allowedDevices = [
        {
          node = "/dev/net/tun";
          modifier = "rwm";
        }
      ];
      bindMounts = {
        "/var/lib/cliproxyapi" = {
          hostPath = cfg.stateDir;
          isReadOnly = false;
        };
        "/var/lib/tailscale" = {
          hostPath = cfg.tailscaleStateDir;
          isReadOnly = false;
        };
        "${bridgeContainerDir}" = {
          hostPath = bridgeHostDir;
          isReadOnly = false;
        };
      };

      config =
        { config, pkgs, ... }:
        {
          system.stateVersion = lib.mkDefault "24.11";
          networking.useHostResolvConf = lib.mkDefault true;
          networking.firewall = {
            enable = true;
            trustedInterfaces = [ "lo" ];
            interfaces = lib.genAttrs peerInterfaces (_: {
              allowedTCPPorts = [ cfg.peerPort ];
            });
          };

          # Dedicated, independent Tailscale daemon inside the container.
          services.tailscale = {
            enable = true;
            openFirewall = true;
          };

          environment.systemPackages = [
            cfg.package
            pkgs.tailscale
          ];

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
            environment = lib.optionalAttrs (cfg.managementPanel != null) {
              MANAGEMENT_STATIC_PATH = "${cfg.managementPanel}";
            };
            serviceConfig = {
              ExecStartPre = "${initScript}";
              ExecStart = "${lib.getExe cfg.package} -config /var/lib/cliproxyapi/config.yaml";
              WorkingDirectory = "/var/lib/cliproxyapi";
              Restart = "on-failure";
              RestartSec = 5;
            };
          };

          # Exposes container 127.0.0.1:<hostPort> ONLY over the bind-mounted Unix socket.
          systemd.services.cliproxyapi-bridge = {
            description = "Unix socket bridge to container localhost CLIProxyAPI";
            after = [ "cliproxyapi.service" ];
            requires = [ "cliproxyapi.service" ];
            wantedBy = [ "multi-user.target" ];
            serviceConfig = {
              ExecStart = "${pkgs.socat}/bin/socat UNIX-LISTEN:${bridgeSocketContainer},fork,unlink-early,mode=0660 TCP:127.0.0.1:${toString cfg.hostPort}";
              Restart = "always";
              RestartSec = 2;
            };
          };
        };
    };
  };
}
