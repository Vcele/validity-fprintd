{
  description = "Native driver and fprintd-compatible daemon for the Synaptics 06cb:009a fingerprint sensor";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAll (pkgs: {
        default = pkgs.callPackage ./package.nix { };
        validity-fprintd = self.packages.${pkgs.system}.default;
      });

      nixosModules.default = import ./module.nix;

      devShells = forAll (pkgs: {
        default = import ./shell.nix { inherit pkgs; };
      });

      formatter = forAll (pkgs: pkgs.nixfmt-rfc-style);
    };
}
