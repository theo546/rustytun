{
  description = "UDP over fake TCP, rewritten in the kernel by eBPF: phantun's job without a userspace hop";

  inputs.nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.xz";

  outputs =
    { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
      pkgsFor = system: nixpkgs.legacyPackages.${system};
    in
    {
      packages = forAllSystems (system: {
        default = (pkgsFor system).callPackage ./nix/package.nix { };
      });

      nixosModules.default = ./nix/module.nix;

      checks = forAllSystems (system: {
        vm = import ./nix/test.nix {
          pkgs = pkgsFor system;
          module = self.nixosModules.default;
        };
      });

      devShells = forAllSystems (system: {
        default =
          let
            pkgs = pkgsFor system;
          in
          pkgs.mkShell {
            packages = [
              pkgs.cargo
              pkgs.clippy
              pkgs.rustc
              pkgs.rustfmt
            ];
          };
      });

      formatter = forAllSystems (system: (pkgsFor system).nixfmt-tree);
    };
}
