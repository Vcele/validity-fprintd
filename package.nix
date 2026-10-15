# validity-fprintd, laid out like the fprintd package so that it can be used as
# `services.fprintd.package`: PAM, D-Bus activation, polkit and the fprintd-* CLI
# tools keep working unchanged.
{
  lib,
  rustPlatform,
  fetchurl,
  runCommand,
  innoextract,
  pkg-config,
  libusb1,
  fprintd,
}:

let
  # Lenovo's Windows driver; the build extracts the Synaptics data blobs from it
  # (see build.rs), so they are not part of this repository.
  lenovoDriver = fetchurl {
    url = "https://download.lenovo.com/pccbbs/mobiles/nz3gf07w.exe";
    sha512 = "a4a4e6058b1ea8ab721953d2cfd775a1e7bc589863d160e5ebbb90344858f147d695103677a8df0b2de0c95345df108bda97196245b067f45630038fb7c807cd";
  };
  driverDll = runCommand "synaWudfBioUsb.dll" { nativeBuildInputs = [ innoextract ]; } ''
    innoextract -s -d x --include synaWudfBioUsb.dll ${lenovoDriver}
    find x -name synaWudfBioUsb.dll -exec cp {} $out \;
  '';
in
rustPlatform.buildRustPackage {
  pname = "validity-fprintd";
  version = "0.1.0";

  src = lib.cleanSourceWith {
    src = ./.;
    filter =
      path: type:
      !(builtins.elem (baseNameOf path) [
        "target"
        "vendor"
        "result"
      ]);
  };

  cargoLock.lockFile = ./Cargo.lock;

  env.VALIDITY_DRIVER_DLL = "${driverDll}";

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ libusb1 ];

  postInstall = ''
    install -Dm644 dist/fprintd.service $out/lib/systemd/system/fprintd.service
    install -Dm644 dist/net.reactivated.Fprint.service $out/share/dbus-1/system-services/net.reactivated.Fprint.service
    substituteInPlace $out/lib/systemd/system/fprintd.service $out/share/dbus-1/system-services/net.reactivated.Fprint.service \
      --replace-fail @out@ $out

    # Unchanged pieces from fprintd: D-Bus policy, polkit actions, PAM module and CLI clients.
    install -Dm644 ${fprintd}/share/dbus-1/system.d/net.reactivated.Fprint.conf -t $out/share/dbus-1/system.d
    install -Dm644 ${fprintd}/share/polkit-1/actions/net.reactivated.fprint.device.policy -t $out/share/polkit-1/actions
    mkdir -p $out/lib/security
    ln -s ${fprintd}/lib/security/pam_fprintd.so $out/lib/security/pam_fprintd.so
    for tool in fprintd-enroll fprintd-verify fprintd-list fprintd-delete; do
      ln -s ${fprintd}/bin/$tool $out/bin/$tool
    done
  '';

  meta = {
    description = "Native driver and fprintd-compatible daemon for the Synaptics 06cb:009a fingerprint sensor";
    homepage = "https://github.com/Vcele/validity-fprintd";
    # The source is MIT; the binary embeds data blobs extracted from Lenovo's driver.
    license = with lib.licenses; [
      mit
      unfreeRedistributable
    ];
    platforms = lib.platforms.linux;
    mainProgram = "validity-fprintd";
  };
}
