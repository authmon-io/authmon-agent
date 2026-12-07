{
  description = "Sends sshd authentication events from Linux servers to Authmon";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    {
      self,
      nixpkgs,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          authmon-agent = pkgs.callPackage ./nix/package.nix { };
        in
        {
          inherit authmon-agent;
          default = authmon-agent;
        }
      );

      overlays.default = final: _prev: {
        authmon-agent = final.callPackage ./nix/package.nix { };
      };

      nixosModules = {
        authmon-agent = import ./nix/module.nix;
        default = self.nixosModules.authmon-agent;
      };

      checks = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          package = self.packages.${system}.authmon-agent;
          vm-test = import ./nix/vm-test.nix {
            inherit pkgs;
            authmon-agent = self.packages.${system}.authmon-agent;
            nixosModule = self.nixosModules.default;
          };
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              clippy
              rustc
              rustfmt
            ];
          };
        }
      );
    };
}
