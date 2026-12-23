import * as aws from "@pulumi/aws";
import * as pulumi from "@pulumi/pulumi";
import { sharedKey } from "curve25519-js";
import { WireguardReady } from "./wireguardReady";
import assert = require("assert");
import { readFileSync } from "fs";
import { join } from "path";

const config = new pulumi.Config();
export const region = aws.config.region;
assert(region);
export const wgPort = config.getNumber("wgPort") || 53; // TODO: randomize

const ifAddress = config.require("ifAddress");
const privateKey = config.requireSecret("privateKey");
const STACK = pulumi.getStack();
const domain = config.get("domain");
export const peerPath = `/mondoxs2/${STACK}/peers`;

export const fqdn = domain ? `${STACK}.${domain}` : undefined;

function curve25519PubFromPriv(privBase64: string): string {
  const priv = Buffer.from(privBase64, "base64");
  let _9 = new Uint8Array(32);
  _9[0] = 9;
  return Buffer.from(sharedKey(priv, _9)).toString("base64");
}

assert.equal(
  curve25519PubFromPriv("SH8Xsdfjql5wWIvne6jyzFb3vAS6045GI6U4mhaYjWI="),
  "RJPdAPUoLN/56U7UrjjlMuxhEIZQBvH51DuNJwM+wXg="
);

export const publicKey = pulumi.unsecret(
  privateKey.apply((sk) => curve25519PubFromPriv(sk!))
);

// Pin an AMI explicitly to rotate the instance to a particular image. Unpinned
// instances use the latest AL2023 image at creation and keep it until replaced.
const amiId = config.get("amiId");

// Find the latest standard Amazon Linux 2023 AMI for x64, EBS-backed instances.
const ami = aws.ec2.getAmiOutput({
  filters: [
    {
      name: "name",
      values: ["al2023-ami-2023.*-kernel-*-x86_64"],
    },
    {
      name: "owner-alias",
      values: ["amazon"],
    },
    {
      name: "architecture",
      values: ["x86_64"],
    },
    {
      name: "virtualization-type",
      values: ["hvm"],
    },
    {
      name: "root-device-type",
      values: ["ebs"],
    },
  ],
  mostRecent: true,
  owners: ["amazon"],
});

const desiredImageId = amiId ? pulumi.output(amiId) : ami.id;

const sg = new aws.ec2.SecurityGroup("secgroup", {
  ingress: [
    {
      protocol: "udp",
      fromPort: wgPort,
      toPort: wgPort,
      cidrBlocks: ["0.0.0.0/0"],
    },
    // By default, security groups do not allow any inbound ICMP traffic.
    // If you don't explicitly configure an ICMP inbound rule for your security group, PMTUD is blocked.
    // https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/network_mtu.html
    // Allow IPv4 ICMP fragmentation needed (Path MTU Discovery)
    {
      protocol: "icmp",
      fromPort: 3,
      toPort: 4,
      cidrBlocks: ["0.0.0.0/0"],
    },
  ],
  egress: [
    { protocol: "-1", fromPort: 0, toPort: 0, cidrBlocks: ["0.0.0.0/0"] },
  ],
});

// Write private key to AWS secrets manager TODO: make this optional
const pkSecret = new aws.secretsmanager.Secret("privateKey", {});
const secretVersion = new aws.secretsmanager.SecretVersion(
  "secretVersion",
  {
    secretId: pkSecret.id,
    secretString: privateKey,
  },
  {
    parent: pkSecret,
    aliases: [{ parent: pulumi.rootStackResource }],
  }
);

export const secretId = pkSecret.name;

// wireguard-tools for el7, from the EPEL archive (EPEL 7 went EOL 2024-06-30).
// TODO: mirror this RPM to S3, or move to an AMI with WireGuard pre-installed.
const WIREGUARD_TOOLS_RPM =
  "https://archives.fedoraproject.org/pub/archive/epel/7/x86_64/Packages/w/wireguard-tools-1.0.20210914-1.el7.x86_64.rpm";

// Only static infrastructure settings appear in cloud-init. Peer changes are
// fetched from Parameter Store by a timer or an immediate SSM Run Command.
const indent = (value: string) =>
  value
    .trimEnd()
    .split("\n")
    .map((line) => `      ${line}`)
    .join("\n");
const syncScript = indent(
  readFileSync(join(__dirname, "sync-peers.py"), "utf8")
);
const settings = pulumi.jsonStringify({
  region,
  address: ifAddress,
  port: wgPort,
  // The marker is created externally by clients.js init. Refuse to launch
  // against a missing or partially migrated peer store.
  peerPath: aws.ssm
    .getParameterOutput({
      name: `${peerPath}-initialized`,
      withDecryption: false,
    })
    .name.apply(() => peerPath),
  secretId: pkSecret.id,
});
const userData = pulumi.interpolate`#cloud-config
package_update: false
package_upgrade: false
repo_upgrade: none
write_files:
  - path: /etc/wireguard/mondoxs.json
    permissions: "0600"
    content: |
      ${settings}
  - path: /usr/local/sbin/mondoxs-sync
    permissions: "0700"
    content: |
${syncScript}
  - path: /etc/systemd/system/mondoxs-sync.service
    content: |
      [Unit]
      Description=Synchronize WireGuard peers from SSM
      Wants=network-online.target
      After=network-online.target
      [Service]
      Type=oneshot
      ExecStart=/usr/local/sbin/mondoxs-sync
  - path: /etc/systemd/system/mondoxs-sync.timer
    content: |
      [Unit]
      Description=Refresh WireGuard peers
      [Timer]
      OnBootSec=30s
      OnUnitActiveSec=60s
      [Install]
      WantedBy=timers.target
runcmd:
  - |
    set -eu
    . /etc/os-release
    if [ "$VERSION_ID" = "2" ]; then
      yum install -y python3 ${WIREGUARD_TOOLS_RPM}
    else
      dnf install -y python3 wireguard-tools iptables-nft
    fi
    # Permit WireGuard to bind UDP 53 even on images with a DNS stub enabled.
    if [ "${wgPort}" = "53" ] && systemctl is-active --quiet systemd-resolved; then
      mkdir -p /etc/systemd/resolved.conf.d
      printf '[Resolve]\\nDNSStubListener=no\\n' > /etc/systemd/resolved.conf.d/99-mondoxs.conf
      ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
      systemctl restart systemd-resolved
    fi
  - echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/90-wireguard.conf
  - sysctl --system
  - systemctl daemon-reload
  - systemctl enable --now mondoxs-sync.timer
  - systemctl start mondoxs-sync.service
`;

// Create a role that can be assumed by EC2 instances TODO: make this optional
const accountId = aws.getCallerIdentityOutput().accountId;
const partition = aws.getPartitionOutput().partition;
const peerStoreArns = [
  pulumi.interpolate`arn:${partition}:ssm:${region}:${accountId}:parameter${peerPath}`,
  pulumi.interpolate`arn:${partition}:ssm:${region}:${accountId}:parameter${peerPath}/*`,
  pulumi.interpolate`arn:${partition}:ssm:${region}:${accountId}:parameter${peerPath}-initialized`,
];
const instanceRole = new aws.iam.Role("instance-role", {
  // The ssm-agent is preinstalled in the Amazon Linux AMI but can't register without this,
  // so Session Manager works out of the box (no SSH ingress needed to debug boot).
  managedPolicyArns: [aws.iam.ManagedPolicy.AmazonSSMManagedInstanceCore],
  assumeRolePolicy: {
    Version: "2012-10-17",
    Statement: [
      {
        Action: "sts:AssumeRole",
        Effect: "Allow",
        Principal: {
          Service: "ec2.amazonaws.com",
        },
      },
    ],
  },
  inlinePolicies: [
    {
      name: "SecretReadAccess",
      policy: pulumi.jsonStringify({
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Action: "secretsmanager:GetSecretValue",
            Resource: pkSecret.arn,
          },
        ],
      }),
    },
    {
      name: "PeerStoreReadAccess",
      policy: pulumi.jsonStringify({
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Action: ["ssm:GetParameter", "ssm:GetParametersByPath"],
            Resource: peerStoreArns,
          },
          // AmazonSSMManagedInstanceCore grants unscoped GetParameter(s).
          // Limit parameter reads to this gateway's own configuration.
          {
            Effect: "Deny",
            Action: [
              "ssm:GetParameter",
              "ssm:GetParameters",
              "ssm:GetParametersByPath",
              "ssm:GetParameterHistory",
            ],
            NotResource: peerStoreArns,
          },
        ],
      }),
    },
  ],
});

const instance_profile = new aws.iam.InstanceProfile("instance_profile", {
  role: instanceRole.name,
});

const instance = new aws.ec2.Instance(
  "wireguard-instance",
  {
    ami: desiredImageId,
    iamInstanceProfile: instance_profile.name,
    instanceInitiatedShutdownBehavior: "terminate",
    instanceType: "t3.nano",
    instanceMarketOptions: { marketType: "spot" },
    metadataOptions: { httpTokens: "required" },
    userData,
    userDataReplaceOnChange: true,
    vpcSecurityGroupIds: [sg.id],
    tags: { Name: `mondoxs-${STACK}`, Project: "mondoxs2", Stack: STACK },
  },
  {
    dependsOn: [secretVersion],
    // Don't replace a healthy instance just because Amazon published a newer AMI.
    ignoreChanges: amiId ? [] : ["ami"],
  }
);

export const imageId = instance.ami;
export const instanceId = instance.id;
export const publicIp = instance.publicIp;
export const endpoint = pulumi.interpolate`${fqdn || publicIp}:${wgPort}`;

// Blocks `pulumi up` until the instance is running and wg-quick@wg0 is confirmed active,
// so a successful deploy actually means "ready for clients", not just "spot request fulfilled".
const wireguardReady = new WireguardReady(
  "wireguard-ready",
  {
    instanceId: instance.id,
    region,
    profile: aws.config.profile,
  },
  { dependsOn: [instance] }
);

export const ready = wireguardReady.ready;
export const readyAt = wireguardReady.readyAt;

if (fqdn) {
  const route53ZoneId =
    config.get("route53ZoneId") ||
    aws.route53.getZoneOutput({
      name: domain,
      privateZone: false,
    }).id;

  const record = new aws.route53.Record(
    "record",
    {
      name: fqdn,
      type: "CNAME",
      ttl: 60,
      zoneId: route53ZoneId,
      records: [instance.publicDns],
    },
    { dependsOn: [wireguardReady] }
  );
}
