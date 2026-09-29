# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A minimal single-file Pulumi (TypeScript) program that provisions a WireGuard VPN server on an
AWS EC2 Spot Instance. All infrastructure logic lives in `index.ts`; there is no build/test suite
beyond TypeScript compilation and `pulumi preview`.

## Environment setup

This project uses Nix (via direnv) to pin `pulumi`, `node`, `awscli2`, and `wireguard-tools`.
`.envrc` runs `use flake`, which loads `shell.nix`. If direnv/nix isn't set up, at minimum you
need Pulumi CLI + Node.js installed to run the commands below.

## Commands

```
pulumi login                       # first-time setup, uses Pulumi Cloud backend
pulumi stack select <name>         # e.g. canada, hk, italia, brazil (one per Pulumi.<name>.yaml)
pulumi preview                     # show planned changes for the selected stack
pulumi up                          # deploy/update the selected stack
pulumi destroy                     # tear down the selected stack
pulumi config                      # list config for the current stack
npx tsc --noEmit                   # type-check index.ts (compiles per tsconfig.json)
```

There are no unit tests. Validate changes with `pulumi preview` against a real stack (or a throwaway
one) rather than trying to run the code standalone — `index.ts` only runs meaningfully inside the
Pulumi engine.

## Stack configuration

Each region/deployment is its own Pulumi stack, configured via `Pulumi.<stackname>.yaml`
(`canada`, `hk`, `italia`, `brazil` currently exist). Key config values (see `Pulumi.canada.yaml`
as the reference example):

- `aws:profile` / `aws:region` — AWS credentials/region for that stack.
- `mondoxs2:ifAddress` — WireGuard interface CIDR for the server (e.g. `192.168.9.1/24`).
- `mondoxs2:privateKey` — **secret**, the server's WireGuard private key (`pulumi config set --secret`).
- `mondoxs2:peers` — array of `{ publicKey, allowedIPs, presharedKey? }` for each WireGuard client.
- `mondoxs2:sshPublicKey` — public key installed on the instance for SSH.
- `mondoxs2:sshCidrs` — optional list of CIDRs allowed to SSH in (port `sshPort`, default 22).
  If omitted, no SSH ingress rule is created at all (Session Manager is still available).
- `mondoxs2:wgPort` — WireGuard UDP port (default 53).
- `mondoxs2:domain` — optional; if set, the stack's FQDN becomes `<stackname>.<domain>` and a
  Route53 CNAME record is created pointing at the instance.
- `mondoxs2:amiId` — optional; pins the AMI. If unset, the AMI lookup floats to the newest
  matching Amazon Linux 2 image on every deploy, which replaces the instance.

## Architecture / how it fits together

- **Single EC2 Spot Instance** (`t3.nano`, one-time request) runs the actual WireGuard server.
  It has a 2-hour `validUntil` lifetime (`DURATION_MIN`) and is set to terminate on shutdown —
  this is meant to be a cheap, disposable/rotatable box, not a long-lived server. `validUntil`
  is in `ignoreChanges` so re-running `pulumi up` doesn't force a replacement just because time
  has passed.
- **AMI**: looked up dynamically (latest `amzn2-ami-kernel-5.10*` x86_64/EBS/hvm) unless
  `amiId` is pinned in config.
- **WireGuard keypair handling**: the server's public key is derived *locally* in `index.ts` from
  the configured private key using `curve25519-js` (`curve25519PubFromPriv`), so Pulumi can export
  `publicKey` without ever needing the instance to report it back. There's a self-check assertion
  right above it that validates the curve25519 derivation against a known key pair — don't remove it.
- **Secret delivery to the instance**: the private key is stored in AWS Secrets Manager
  (`pkSecret`), and the instance's IAM role is granted `secretsmanager:GetSecretValue` scoped to
  that one secret ARN. Cloud-init's `runcmd` fetches the key at boot and writes it into
  `/etc/wireguard/wg0.conf` (which is written with a `REPLACEME` placeholder via `write_files`,
  then `sed`-patched at boot). If the secret fetch fails, it falls back to `wg genkey` (ephemeral
  key, no persistent identity) rather than failing boot.
- **Cloud-init (`userData`)** is a `pulumi.interpolate` template built from stack config
  (`wgPort`, `ifAddress`, `peers`). It only runs on first boot; `userDataReplaceOnChange: true`
  means changing the interpolated content triggers a full instance replacement (this is the
  primary mechanism for rotating peers/config — there's no in-place reconfiguration).
- **wireguard-tools install**: fetched directly as an RPM from the EPEL 7 archive rather than via
  `amazon-linux-extras`, because EPEL 7 is EOL and its metalink hangs on boot. See the comment
  above `WIREGUARD_TOOLS_RPM` before changing this.
- **Networking**: a single security group opens the WireGuard UDP port and ICMP (for PMTUD)
  to `0.0.0.0/0`, plus SSH from `sshCidrs` if configured. NAT/forwarding (`iptables` MASQUERADE +
  `ip_forward`) is set up in cloud-init so peers can route through the server to the internet.
- **DNS**: if `domain` is configured, a Route53 CNAME (`<stack>.<domain>`) points at the spot
  instance's public DNS name; otherwise clients connect via the instance's public IP directly.
- **Outputs**: `publicKey`, `endpoint` (fqdn-or-ip + port), `sshUser`, and `tunnelConfigs` — a
  ready-to-use client-side `wg-quick` config per peer (minus the peer's own private key, which
  isn't known to this stack).

## Conventions / gotchas

- Config and code use `TODO`/`FIXME` comments to flag known-incomplete pieces (e.g. SSH key
  pair is not optional yet, ICMP rule isn't narrowed, Spot Fleet isn't used for cheapest instance
  type). Check for these before assuming a feature is fully generalized.
- `Pulumi.yaml` has no default stack; you must always `pulumi stack select` before running
  preview/up/destroy.
- Formatting: `prettier` is a devDependency; run it on `index.ts` if reformatting.
