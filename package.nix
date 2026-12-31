{ pkgs }:

pkgs.buildGoModule {
  pname = "dots-headless-computer";
  version = "0.1.0";
  src = pkgs.lib.cleanSource ./.;
  vendorHash = null;
  subPackages = [
    "cmd/dots-unit-guard"
    "cmd/dots-local-smoke"
    "cmd/dots-local-ctl"
    "cmd/dots-native-forward"
  ];
  env.CGO_ENABLED = 0;
  ldflags = [
    "-s"
    "-w"
    "-X=main.systemctl=${pkgs.systemd}/bin/systemctl"
    "-X=main.busctl=${pkgs.systemd}/bin/busctl"
    "-X=main.uname=${pkgs.coreutils}/bin/uname"
  ];
  meta.platforms = [ "x86_64-linux" ];
  postInstall = ''
    test -x "$out/bin/dots-unit-guard"
    test -x "$out/bin/dots-local-smoke"
    test -x "$out/bin/dots-local-ctl"
    test -x "$out/bin/dots-native-forward"
  '';
}
