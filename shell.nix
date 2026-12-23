{ pkgs ? import ./nix/nixpkgs.nix { } }:
with pkgs;
mkShell {
  buildInputs = [
    awscli2
    gnumake
    # gnused # force Linux `sed` everywhere
    nixfmt
    nodejs_24 # for Pulumi
    python3
    pulumi
    pulumiPackages.pulumi-nodejs
    # saml2aws
    qrencode # QR codes for mobile clients (add-client.js)
    wireguard-tools
  ];
}
