# NixOS VM test for nix/module.nix: verifies authmon-agent reads sshd entries
# from systemd-journald and delivers them over HTTPS under systemd hardening.
{
  pkgs,
  authmon-agent,
  nixosModule,
}:

let
  token = "amh_test_host_token";
  serverHost = "authmon.test";

  cert = pkgs.runCommand "authmon-test-cert" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir -p "$out"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
      -subj "/CN=Authmon Test CA" -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign" \
      -keyout ca.key -out "$out/ca.pem"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -subj "/CN=${serverHost}" \
      -keyout "$out/key.pem" -out server.csr
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' \
      "${serverHost}" > ext.cnf
    openssl x509 -req -in server.csr -CA "$out/ca.pem" -CAkey ca.key -CAcreateserial \
      -days 3650 -extfile ext.cnf -out "$out/cert.pem"
  '';

  fakeServer = pkgs.writers.writePython3 "authmon-fake-server" {
    flakeIgnore = [ "E501" ];
  } (builtins.readFile ./fake-server.py);
in
pkgs.testers.runNixOSTest {
  name = "authmon-agent";

  nodes.machine =
    { lib, ... }:
    {
      imports = [ nixosModule ];

      services.authmon-agent = {
        enable = true;
        package = authmon-agent;
        url = "https://${serverHost}:8443";
        tokenFile = toString (pkgs.writeText "authmon-token" "${token}\n");
        caFile = "${cert}/ca.pem";
      };

      # Start authmon-agent after the fake HTTPS server is listening.
      systemd.services.authmon-agent.wantedBy = lib.mkForce [ ];

      systemd.services.fake-authmon = {
        wantedBy = [ "multi-user.target" ];
        environment = {
          PORT = "8443";
          CERT = "${cert}/cert.pem";
          KEY = "${cert}/key.pem";
          TOKEN = token;
          LOG = "/tmp/authmon-events.jsonl";
        };
        serviceConfig.ExecStart = fakeServer;
      };

      networking.hosts."127.0.0.1" = [ serverHost ];
    };

  testScript = ''
    import json

    machine.wait_for_unit("fake-authmon.service")
    machine.wait_for_open_port(8443)

    machine.succeed("systemctl start authmon-agent.service")
    machine.wait_for_unit("authmon-agent.service")

    # Wait briefly for journalctl --follow --lines=0 to attach to the journal.
    machine.wait_until_succeeds("pgrep -u authmon-agent -x journalctl", timeout=15)

    machine.succeed("logger -p auth.info -t sshd -- 'Accepted publickey for alice from 203.0.113.7 port 51234 ssh2'")
    machine.succeed("logger -p authpriv.info -t sshd-session -- 'session opened for user alice'")
    machine.succeed("logger -p auth.notice -t sshd-auth -- 'Failed password for invalid user bob'")
    machine.succeed("logger -p auth.info -t sudo -- 'ignore-other-program'")

    machine.wait_until_succeeds(
        "grep -q 'Failed password for invalid user bob' /tmp/authmon-events.jsonl",
        timeout=30,
    )

    rows = [
        json.loads(line)
        for line in machine.succeed("cat /tmp/authmon-events.jsonl").splitlines()
    ]
    events = [(r["program"], r["message"]) for r in rows if r["kind"] == "event"]
    assert ("sshd", "Accepted publickey for alice from 203.0.113.7 port 51234 ssh2") in events, events
    assert ("sshd-session", "session opened for user alice") in events, events
    assert ("sshd-auth", "Failed password for invalid user bob") in events, events
    assert all("ignore-other-program" not in msg for _, msg in events), events

    assert machine.succeed("stat -c '%U:%G %a' /run/authmon-agent/agent.conf").strip() == "authmon-agent:authmon-agent 600"
    assert machine.succeed("stat -c '%U:%G %a' /var/lib/authmon-agent").strip() == "authmon-agent:authmon-agent 700"
    cmdline = machine.succeed("tr '\\0' ' ' < /proc/$(systemctl show -p MainPID --value authmon-agent)/cmdline")
    assert "${token}" not in cmdline, cmdline
  '';
}
