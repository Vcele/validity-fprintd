# NixOS module: replaces fprintd + libfprint-tod with validity-fprintd for the
# Synaptics 06cb:009a sensor. Everything that integrates with fprintd (PAM's
# fprintAuth, D-Bus activation, polkit, KDE/GNOME settings) keeps working.
{ config, lib, pkgs, ... }:

let
  cfg = config.services.validity-fprintd;
  args = lib.concatMapStringsSep " " (u: "--sid ${lib.escapeShellArg "${u}=${cfg.sidMap.${u}}"}") (lib.attrNames cfg.sidMap);
in
{
  options.services.validity-fprintd = {
    enable = lib.mkEnableOption "validity-fprintd for the Synaptics 06cb:009a fingerprint sensor";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      description = "validity-fprintd package.";
    };

    calibDataFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Calibration data created when the sensor was paired (python-validity's calib-data.bin).";
    };

    sidMap = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = { alice = "S-1-5-21-123456789-1111111456-1111111123-1000"; };
      description = ''
        Users whose prints were enrolled on the sensor under a Windows SID other than
        python-validity's default (S-1-5-21-111111111-1111111111-1111111111-<uid>).
      '';
    };

    startAtBoot = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Open the sensor at boot instead of on first use, so the first unlock is instant.";
    };
  };

  config = lib.mkIf cfg.enable {
    services.fprintd = {
      enable = true;
      package = cfg.package;
      tod.enable = lib.mkForce false;
    };

    systemd.services.fprintd = {
      wantedBy = lib.mkIf cfg.startAtBoot [ "multi-user.target" ];
      environment.VALIDITY_CALIB_DATA = lib.mkIf (cfg.calibDataFile != null) "${cfg.calibDataFile}";
      serviceConfig.ExecStart = [ "" "${cfg.package}/bin/validity-fprintd daemon ${args}" ];
    };
  };
}
