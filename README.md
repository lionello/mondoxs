# mondoxs

Regional [WireGuard](https://www.wireguard.com) IPv4 internet exit gateways on EC2 Spot, provisioned by [Pulumi](https://www.pulumi.com). Each stack stores its WireGuard private key in Secrets Manager and its client peers in SSM Parameter Store. The instance pulls the configuration on boot, then every 60 seconds. Client changes also request an immediate in-place refresh via SSM Run Command.

## Setup and migrate

Use `nix develop` (or install Node 24, Pulumi, AWS CLI, WireGuard tools and `qrencode`), then `npm ci`. Configure a Pulumi stack following `Pulumi.canada.yaml`. The AWS credentials for that stack must be available to both Pulumi and the client CLI.

For an existing stack, migrate its current peers before the first deployment with this version:

```sh
make init STACK=canada
make preview STACK=canada
make up STACK=canada
```

`init` copies existing `mondoxs2:peers` entries, their addresses, public keys, optional PSKs, and names from YAML comments into regional SecureString parameters. It is safe to retry after an incomplete import. It becomes a no-op once initialized. For a new stack, it creates an empty peer store. `make up` runs `init` automatically. If running the Pulumi CLI directly, initialize the store first.

The first deployment creates an EC2 instance managed directly as Spot and replaces the old Spot request. Review the preview before deploying. Verify that the old EC2 instance actually terminates after the cutover, and inspect any previously orphaned Spot instances separately. DNS switches after the new instance passes its SSM WireGuard readiness check. Existing client keys and addresses remain valid. For a stack without a DNS domain, clients need the new public endpoint after replacement. Clients using DNS may need to reconnect to resolve the new IP.

The default image is Amazon Linux 2023. Pin `mondoxs2:amiId` to upgrade to a specific AMI; routine updates keep the current AMI. The image must provide the WireGuard kernel module and SSM Agent. Previously pinned Amazon Linux 2 images are supported for migration, but AWS recommends moving to AL2023.

## Manage clients

```sh
make client STACK=canada NAME=my-phone
make client STACK=canada NAME=my-router PSK=1 OUTPUT=router.conf
make clients STACK=canada
make rotate STACK=canada NAME=my-phone
make remove STACK=canada NAME=my-phone
make sync STACK=canada
```

The CLI also works directly, without changing the selected stack:

```sh
node clients.js add my-phone --stack canada --no-qr --output phone.conf
node clients.js --help
```

`add-client.js NAME` remains a shortcut for `clients.js add NAME`. The `add` and `rotate` commands generate a private key locally, save a complete `.conf` with permissions `0600`, print it to stdout, and show a terminal QR code on stderr. Import the file into the WireGuard app or scan the QR code. On Linux, use an interface filename of at most 15 characters for `wg-quick`. Keep the file private. Generated configs are gitignored and existing files are never overwritten.

Each client gets an unused IPv4 `/32` address in the stack subnet. Use a name or IP from `list` to rotate/revoke it. Rotation replaces the old key (and PSK if configured) while preserving its address. Operations on different addresses use independent SSM parameters; serializing edits to the same peer avoids conflicting rotations or revocations. If the instance is unavailable, a mutation is still persisted and the gateway will reconcile after it returns. Stacks with a configured DNS domain can create new client configurations while the gateway is absent. A gateway without DNS needs a previously deployed public endpoint.

After initialization, manage peers through the CLI. The old `mondoxs2:peers` config is solely the one-time migration source. Updates to it have no effect on the gateway. `make destroy` tears down the Pulumi infrastructure but retains the independent SSM peer store for the next deployment.

## Administration

Only the WireGuard UDP port (default 53) and IPv4 ICMP fragmentation-needed messages are allowed inbound. Administration uses SSM Session Manager with IAM and outbound HTTPS; no SSH key or SSH listener rule is required.

The EC2 instance reads `/mondoxs2/<stack>/peers` and has no peer-store write permissions. The CLI uses the stack's AWS region/profile, so operator credentials need the SSM Parameter Store read/write/delete and Run Command permissions. To troubleshoot a running instance, use Session Manager and `systemctl status mondoxs-sync.service`, `journalctl -u mondoxs-sync.service`, or `wg show`. An unsuccessful store fetch leaves the current tunnel configuration intact and is retried by the timer.

Run `make check` for TypeScript checking and local tests of migration, client configuration, peer validation, boot and live sync. These tests do not require AWS credentials.
