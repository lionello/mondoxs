# CLAUDE.md

## Project

`mondoxs2` is a Pulumi TypeScript project for regional WireGuard internet exit gateways on EC2 Spot. `index.ts` provisions AWS infrastructure, `sync-peers.py` reconciles the running WireGuard interface, `clients.js` manages peers, and `wireguardReady.ts` waits until a new instance is operational. See README.md for the migration and client workflows.

## Environment and commands

Use `nix develop` to get Pulumi, Node 24, AWS CLI, Python, `wg`, and `qrencode`. Install dependencies with `npm ci`.

```
make init STACK=canada     # initialize independent SSM store once
make preview STACK=canada  # preview cloud changes
make up STACK=canada       # deploy/refresh infrastructure
make client STACK=canada NAME=phone
make clients STACK=canada
make check                 # TypeScript and local tests
```

The local tests mock cloud operations. Validate infrastructure changes with `pulumi preview` for an authenticated stack before applying them.

## Stack configuration

Each region is its own stack (canada, hk, italia, brazil). The tracked YAML files are also the initial migration source.

- `aws:profile` / `aws:region` select credentials and region.
- `mondoxs2:ifAddress` is the WireGuard IPv4 interface CIDR, e.g. `192.168.9.1/24`.
- `mondoxs2:privateKey` is the secret WireGuard server private key.
- `mondoxs2:peers` is a one-time migration source, imported by `clients.js init`; subsequent peer management uses Parameter Store.
- `mondoxs2:wgPort` is the UDP port (default 53).
- `mondoxs2:domain` is optional; the gateway uses `<stack>.<domain>` via Route53.
- `mondoxs2:amiId` optionally pins the image. The default is the latest standard Amazon Linux 2023 AMI at instance creation.

## Architecture

- `aws.ec2.Instance` with `instanceMarketOptions.marketType = "spot"` manages the actual EC2 instance lifecycle. Its AMI is stable across routine updates unless explicitly pinned to a different image. Static cloud-init changes still trigger replacement.
- The server public key is derived from the Pulumi secret private key. The server retrieves the latter from Secrets Manager. A failed fetch must never generate a replacement identity.
- The independent regional peer store lives under `/mondoxs2/<stack>/peers`, with one SecureString per `/32` IPv4 client and a separate initialized marker. The instance only reads that store. It survives `pulumi destroy`.
- Cloud-init installs the synchronization script and systemd timer. On boot and every minute, the script fetches and validates the complete configuration. It starts `wg-quick@wg0` on first boot and uses `wg syncconf` for live changes. Client commands request an immediate sync via SSM.
- The security group allows only WireGuard UDP ingress and ICMP for PMTUD. SSM Session Manager is the administrative path. Forwarded traffic to link-local metadata is blocked.
- `wireguardReady.ts` verifies EC2 status and the actual WireGuard service through SSM before the DNS record is updated.
- Private client keys only exist in local generated `.conf` files and terminal output (including QR codes). Do not commit or log those files.
