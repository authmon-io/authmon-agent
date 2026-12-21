# NixOS module for authmon-agent (forwards sshd authentication events to Authmon).
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.authmon-agent;

  # Declarative mode: renders /run/authmon-agent/agent.conf from LoadCredential
  # so the host token never enters the Nix store or a command line.
  runWithTokenFile = pkgs.writeShellApplication {
    name = "authmon-agent-run";
    runtimeInputs = [
      cfg.package
      pkgs.systemd
    ];

    text = ''
      token=$(tr -d '\r\n' < "$CREDENTIALS_DIRECTORY/host-token")
      if [ -z "$token" ]; then
        echo "authmon-agent: token file is empty" >&2
        exit 1
      fi

      conf=/run/authmon-agent/agent.conf
      umask 077
      cat > "$conf" <<EOF
      url=${cfg.url}
      hostname=${cfg.hostname}
      host_token=$token
      source=${cfg.source}
      state_dir=/var/lib/authmon-agent
      ${lib.optionalString (cfg.caFile != null) "ca_file=${cfg.caFile}"}
      EOF

      exec authmon-agent run --config "$conf"
    '';
  };
in
{
  options.services.authmon-agent = {
    enable = lib.mkEnableOption "the Authmon SSH login event agent";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = "The authmon-agent package to run.";
    };

    configFile = lib.mkOption {
      type = lib.types.str;
      default = "/etc/authmon-agent/agent.conf";
      description = ''
        Path to `agent.conf` written by `authmon-agent enroll`. Ignored when
        `tokenFile` is set.
      '';
    };

    tokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Optional path to a file containing the per-host token (`amh_...`), for
        example from sops-nix or agenix. When set, the service generates a
        runtime `agent.conf` using `LoadCredential` instead of reading
        `configFile`.
      '';
    };

    url = lib.mkOption {
      type = lib.types.str;
      default = "https://app.authmon.io";
      description = "Authmon server base URL (used when `tokenFile` is set).";
    };

    hostname = lib.mkOption {
      type = lib.types.str;
      default = config.networking.hostName;
      defaultText = lib.literalExpression "config.networking.hostName";
      description = "Hostname reported to Authmon (used when `tokenFile` is set).";
    };

    source = lib.mkOption {
      type = lib.types.str;
      default = "journal";
      description = "Log source: `auto`, `journal`, or `file:/path` (used when `tokenFile` is set).";
    };

    caFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Optional PEM CA certificate file to trust instead of built-in roots (used when `tokenFile` is set).";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    users.users.authmon-agent = {
      isSystemUser = true;
      group = "authmon-agent";
      extraGroups = [ "systemd-journal" ];
    };
    users.groups.authmon-agent = { };

    systemd.services.authmon-agent = {
      description = "Authmon agent (forwards sshd login events)";
      documentation = [ "https://github.com/authmon-io/authmon-agent" ];
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];

      # authmon-agent invokes journalctl when reading from systemd-journald.
      path = [ pkgs.systemd ];

      serviceConfig = {
        Type = "simple";
        User = "authmon-agent";
        Group = "authmon-agent";
        SupplementaryGroups = [ "systemd-journal" ];
        StateDirectory = "authmon-agent";
        StateDirectoryMode = "0700";
        Restart = "always";
        RestartSec = 5;

        ExecStart =
          if cfg.tokenFile != null then
            lib.getExe runWithTokenFile
          else
            "${lib.getExe cfg.package} run --config ${lib.escapeShellArg cfg.configFile}";

        # Hardening: keep in step with packaging/authmon-agent.service.
        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        AmbientCapabilities = "";
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
        ];
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
        ];
        UMask = "0077";
      }
      // lib.optionalAttrs (cfg.tokenFile != null) {
        RuntimeDirectory = "authmon-agent";
        RuntimeDirectoryMode = "0700";
        LoadCredential = "host-token:${cfg.tokenFile}";
      };
    };
  };
}
