self:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.cf-ddns;
  toml = pkgs.formats.toml { };
in
{
  options.services.cf-ddns = {
    enable = lib.mkEnableOption "cf-ddns, which updates Cloudflare DNS when this machine's address changes";
    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalMD "the package from this flake";
      description = "The cf-ddns package to run.";
    };
    tokenFile = lib.mkOption {
      type = lib.types.str;
      example = "/var/lib/secrets/cf-ddns-token";
      description = "File holding the Cloudflare API token. Keep it out of the Nix store.";
    };
    settings = lib.mkOption {
      type = toml.type;
      example = { record = [ { name = "home.example.com"; type = "AAAA"; suffix = "::2"; } ]; };
      description = "Contents of config.toml.";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.packages = [
      (pkgs.runCommand "cf-ddns-unit" { } ''
        mkdir -p $out/lib/systemd/system
        substitute ${./cf-ddns.service} $out/lib/systemd/system/cf-ddns.service \
          --replace-fail /usr/local/bin/cf-ddns ${lib.getExe cfg.package} \
          --replace-fail /etc/cf-ddns/config.toml ${toml.generate "cf-ddns.toml" cfg.settings} \
          --replace-fail /etc/cf-ddns/token ${cfg.tokenFile}
      '')
    ];
    systemd.services.cf-ddns.wantedBy = [ "multi-user.target" ];
  };
}
