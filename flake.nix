{
  description = "Pocket Signer development shell (Linux and Android 15)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      # Google's NDK host compiler used by build-android-core.sh.
      system = "x86_64-linux";

      pkgs = import nixpkgs {
        inherit system;
        config = {
          allowUnfree = true;
          android_sdk.accept_license = true;
        };
      };

      jdk = pkgs.jdk17;
      go = pkgs.go_1_27;
      # AGP 8.7.3 requires Gradle >= 8.9. Use the Gradle 8 series
      # and avoid the Nix derivation build-phase hooks in this dev shell.
      gradle = pkgs.gradle_8.unwrapped.override { java = jdk; };

      ndkVersion = "28.2.13676358";
      buildToolsVersion = "35.0.0";

      android = pkgs.androidenv.composeAndroidPackages {
        platformVersions = [ "35" ];
        # AGP 8.7 defaults to 34.0.0; also include Android 15 build tools.
        buildToolsVersions = [ "34.0.0" buildToolsVersion ];
        includeNDK = true;
        ndkVersions = [ ndkVersion ];
        includeCmake = false;
        includeEmulator = false;
        includeSystemImages = false;
        includeSources = false;
      };

      sdk = "${android.androidsdk}/libexec/android-sdk";
      ndk = "${sdk}/ndk/${ndkVersion}";
    in
    {
      devShells.${system}.default = assert pkgs.lib.versionAtLeast go.version "1.27.5";
        pkgs.mkShell {
          packages = [
            go
            jdk
            gradle
            android.androidsdk
            pkgs.git
            pkgs.gcc
            pkgs.pkg-config
            pkgs.openssh
            pkgs.zip
            pkgs.unzip
          ];

          JAVA_HOME = jdk.home;
          GOTOOLCHAIN = "local";

          ANDROID_HOME = sdk;
          ANDROID_SDK_ROOT = sdk;
          ANDROID_NDK_HOME = ndk;
          ANDROID_NDK_ROOT = ndk;

          shellHook = ''
            # Use Nix-patched Android binaries rather than Maven's AAPT2
            # binary, which may not run on NixOS.
            export GRADLE_OPTS="''${GRADLE_OPTS:-} -Dorg.gradle.project.android.aapt2FromMavenOverride=${sdk}/build-tools/${buildToolsVersion}/aapt2"
            export PATH="${sdk}/platform-tools:${sdk}/build-tools/${buildToolsVersion}:$PATH"
          '';
        };
    };
}
