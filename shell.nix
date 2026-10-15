# Development shell (`nix develop` or `nix-shell`). Run tools/fetch-driver.sh once.
{ pkgs ? import <nixpkgs> { } }:
pkgs.mkShell {
  nativeBuildInputs = with pkgs; [ cargo rustc rustfmt clippy pkg-config curl innoextract ];
  buildInputs = with pkgs; [ libusb1 ];
  RUST_BACKTRACE = "1";
}
