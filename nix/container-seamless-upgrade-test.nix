# NixOS VM test: switching the host to a configuration with a new CLIProxyAPI
# build (or management panel, or host-only change) reloads the systemd-nspawn
# container and hands the running cliproxyapi process over inside it without
# restarting the container, dropping the socket bridge, or interrupting any
# host client.
{
  pkgs,
  self,
}:
let
  system = pkgs.stdenv.hostPlatform.system;
  base = self.packages.${system}.cliproxyapi;
  # Same source as a distinct build and store path.
  upgraded = pkgs.callPackage ../package.nix {
    src = self;
    rev = "vmtest-upgraded";
  };
  panelBase = pkgs.runCommand "panel-base" { } ''
    mkdir -p $out
    echo "panel-base" > $out/management.html
  '';
  panelUpgraded = pkgs.runCommand "panel-upgraded" { } ''
    mkdir -p $out
    echo "panel-upgraded" > $out/management.html
  '';
  probe = self.packages.${system}.handoff-probe;
  configYaml = pkgs.writeText "config.yaml" ''
    config-version: 8
    server:
      host: "127.0.0.1"
      port: 8317
    management:
      allow-remote: false
      disable-auto-update-panel: true
      secret-key: "vmtest-mgmt-key"
    access:
      api-keys: ["client-key"]
    oauth:
      auth-dir: "/var/lib/cliproxyapi/auths"
    peers:
      listen-port: 8318
      listen-interfaces: ["lo"]
    api-keys:
      claude:
        - name: fake-claude
          base-url: "http://127.0.0.1:18001"
          models: [{name: "claude-fake"}]
          keys: [{api-key: "key-a"}, {api-key: "key-b"}]
      codex:
        - name: fake-codex
          base-url: "https://127.0.0.1:18002/codex"
          models: [{name: "gpt-fake"}]
          keys: [{api-key: "codex-key", websockets: true}]
  '';
in
pkgs.testers.runNixOSTest {
  name = "cliproxyapi-container-seamless-upgrade";

  nodes.machine =
    { lib, ... }:
    {
      imports = [ self.nixosModules.container ];
      virtualisation.memorySize = 2048;
      environment.systemPackages = [ probe ];

      services.cliproxyapi-container = {
        enable = true;
        package = base;
        managementPanel = panelBase;
        extraArgs = [ "-local-model" ];
        environment.SSL_CERT_FILE = "/tmp/probe/ca.pem";
      };

      # Run fake upstreams inside the container on 127.0.0.1 so the proxy hits
      # them locally while the client runs on the host across both socket bridges.
      containers.cliproxyapi.config = {
        environment.systemPackages = [
          probe
          pkgs.iproute2
        ];
        systemd.services.handoff-probe-upstreams = {
          description = "Fake upstreams for container seamless-upgrade test";
          wantedBy = [ "multi-user.target" ];
          before = [ "cliproxyapi.service" ];
          restartIfChanged = false;
          serviceConfig = {
            ExecStartPre = "${pkgs.coreutils}/bin/mkdir -p /tmp/probe";
            ExecStart = "${probe}/bin/handoff-probe upstreams -claude 127.0.0.1:18001 -codex 127.0.0.1:18002 -ca /tmp/probe/ca.pem";
          };
        };
        systemd.services.cliproxyapi = {
          after = [ "handoff-probe-upstreams.service" ];
          wants = [ "handoff-probe-upstreams.service" ];
        };
      };

      specialisation = {
        upgraded.configuration = {
          services.cliproxyapi-container = {
            package = lib.mkForce upgraded;
            managementPanel = lib.mkForce panelUpgraded;
          };
        };
        # Simulates an unrelated host change to container@cliproxyapi.service
        # (such as host PATH changing while container SYSTEM_PATH stays identical).
        host-unit-change.configuration = {
          systemd.services."container@cliproxyapi".environment.VMTEST_HOST_CHURN = "1";
        };
      };
    };

  testScript = ''
    import json
    import shlex

    def in_container(cmd):
        return machine.succeed(f"nixos-container run cliproxyapi -- bash -c {shlex.quote(cmd)}")

    def proxy_pid():
        return in_container("systemctl show -p MainPID --value cliproxyapi").strip()

    def proxy_binary():
        return in_container("readlink /proc/$(systemctl show -p MainPID --value cliproxyapi)/exe").strip()

    def proxy_panel_env():
        return in_container("tr '\\0' '\\n' < /proc/$(systemctl show -p MainPID --value cliproxyapi)/environ | grep ^MANAGEMENT_STATIC_PATH= || true").strip()

    def wait_proxy_pid_changes(old):
        machine.wait_until_succeeds(
            f"test \"$(nixos-container run cliproxyapi -- systemctl show -p MainPID --value cliproxyapi)\" != {old}"
        )

    def host_pid(unit):
        return machine.succeed(f"systemctl show -p MainPID --value {unit}").strip()

    def container_pid(unit):
        return in_container(f"systemctl show -p MainPID --value {unit}").strip()

    # Seed the test config before starting so cliproxyapi uses our fake upstreams.
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("container@cliproxyapi.service")
    # Using extra-tailscale's primitive must not expose the `extra-tailscale` CLI on host PATH,
    # and the container must preserve its default `cliproxyapi` hostname.
    machine.fail("command -v extra-tailscale")
    assert in_container("hostname").strip() == "cliproxyapi"
    machine.wait_until_succeeds("nixos-container run cliproxyapi -- test -s /tmp/probe/ca.pem")
    machine.succeed("install -D -m 600 ${configYaml} /var/lib/cliproxyapi-container/config.yaml")
    in_container("systemctl restart cliproxyapi.service")
    machine.wait_until_succeeds("curl -fsS http://127.0.0.1:8317/ >/dev/null")
    machine.wait_until_succeeds("nixos-container run cliproxyapi -- test -S /run/cliproxyapi/handoff.sock")

    c_pid_init = host_pid("container@cliproxyapi.service")
    host_bridge_pid_init = host_pid("cliproxyapi-container-proxy-cliproxyapi.service")
    inner_bridge_pid_init = container_pid("cliproxyapi-bridge.service")
    first = proxy_pid()
    assert "${base}" in proxy_binary(), proxy_binary()
    assert "${panelBase}" in proxy_panel_env(), proxy_panel_env()

    machine.succeed("mkdir -p /tmp/probe")
    machine.succeed("nohup handoff-probe client -proxy http://127.0.0.1:8317 -report /tmp/probe/report.json > /tmp/probe/client.log 2>&1 & echo $! > /tmp/probe/client.pid")
    machine.sleep(5)

    with subtest("host switch to upgraded build reloads container and hands over seamlessly"):
        out = machine.succeed("/run/booted-system/specialisation/upgraded/bin/switch-to-configuration test 2>&1")
        print(out)
        wait_proxy_pid_changes(first)
        second = proxy_pid()
        assert "${upgraded}" in proxy_binary(), proxy_binary()
        assert "${panelUpgraded}" in proxy_panel_env(), proxy_panel_env()
        assert host_pid("container@cliproxyapi.service") == c_pid_init, "container restarted!"
        assert host_pid("cliproxyapi-container-proxy-cliproxyapi.service") == host_bridge_pid_init, "host bridge restarted!"
        assert container_pid("cliproxyapi-bridge.service") == inner_bridge_pid_init, "container bridge restarted!"
        # Peer listener port 8318 must be released by old process and bound by new PID.
        machine.wait_until_succeeds(f"nixos-container run cliproxyapi -- ss -ltnp | grep ':8318 ' | grep -q 'pid={second},'")
        machine.sleep(6)

    with subtest("host switch back to base build reloads container and hands over again"):
        out = machine.succeed("/run/booted-system/bin/switch-to-configuration test 2>&1")
        print(out)
        wait_proxy_pid_changes(second)
        third = proxy_pid()
        assert "${base}" in proxy_binary(), proxy_binary()
        assert "${panelBase}" in proxy_panel_env(), proxy_panel_env()
        assert host_pid("container@cliproxyapi.service") == c_pid_init, "container restarted!"
        assert host_pid("cliproxyapi-container-proxy-cliproxyapi.service") == host_bridge_pid_init, "host bridge restarted!"
        assert container_pid("cliproxyapi-bridge.service") == inner_bridge_pid_init, "container bridge restarted!"
        machine.wait_until_succeeds(f"nixos-container run cliproxyapi -- ss -ltnp | grep ':8318 ' | grep -q 'pid={third},'")
        machine.sleep(6)

    with subtest("unrelated host change to container@cliproxyapi reloads without restarting container or proxy"):
        out = machine.succeed("/run/booted-system/specialisation/host-unit-change/bin/switch-to-configuration test 2>&1")
        print(out)
        assert host_pid("container@cliproxyapi.service") == c_pid_init, "container restarted!"
        assert host_pid("cliproxyapi-container-proxy-cliproxyapi.service") == host_bridge_pid_init, "host bridge restarted!"
        assert proxy_pid() == third, "proxy changed PID on host-only unit diff!"
        machine.sleep(4)

    with subtest("host client saw zero errors or reconnects across all switches"):
        machine.succeed("kill $(cat /tmp/probe/client.pid)")
        machine.wait_until_succeeds("test -s /tmp/probe/report.json")
        report = json.loads(machine.succeed("cat /tmp/probe/report.json"))
        print(report)
        assert not report["stream_errors"], report["stream_errors"]
        assert not report["request_errors"], report["request_errors"]
        assert not report["turn_errors"], report["turn_errors"]
        assert report["fresh_connections"] == 0, report
        assert report["codex_conns"] == ["conn=1"], report
        assert report["streams"] >= 4 and report["requests"] >= 40 and report["turns"] >= 30, report
        stats = json.loads(in_container("curl -s http://127.0.0.1:18001/_probe/stats"))
        assert stats["codex_connections"] == 1 and not stats["codex_errors"], stats

    with subtest("container and inner cliproxyapi were reloaded, never restarted during switches"):
        host_journal = machine.succeed("journalctl -u container@cliproxyapi --no-pager")
        assert host_journal.count("Started Container 'cliproxyapi'") == 1, host_journal
        inner_journal = in_container("journalctl -u cliproxyapi --no-pager")
        assert inner_journal.count("took over") == 2, inner_journal
        # Every replaced cliproxyapi process exits once its connections and relays finish.
        machine.wait_until_succeeds(
            "test \"$(nixos-container run cliproxyapi -- pgrep -xc cliproxyapi)\" -eq 1",
            timeout=30,
        )

    with subtest("first-transition fallback without handoff.sock restarts inner service without restarting container"):
        before = proxy_pid()
        in_container("unlink /run/cliproxyapi/handoff.sock")
        in_container("systemctl reload cliproxyapi")
        wait_proxy_pid_changes(before)
        in_container("systemctl is-active cliproxyapi")
        machine.wait_until_succeeds("nixos-container run cliproxyapi -- test -S /run/cliproxyapi/handoff.sock")
        assert host_pid("container@cliproxyapi.service") == c_pid_init, "container restarted during fallback!"
  '';
}
