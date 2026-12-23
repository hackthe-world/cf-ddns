{
  description = "Event-driven dynamic DNS for Cloudflare on Linux";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      forEachSystem = f: nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forEachSystem (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "cf-ddns";
          version = (nixpkgs.lib.importTOML ./Cargo.toml).package.version;
          src = self;
          cargoLock.lockFile = ./Cargo.lock;
          # The build hook asks for a system AWS-LC. Build the bundled one instead.
          preBuild = "export AWS_LC_SYS_USE_SYSTEM=0";
          meta.mainProgram = "cf-ddns";
        };
      });
      nixosModules.default = import ./packaging/module.nix self;
    };
}
