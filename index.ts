import * as aws from "@pulumi/aws";
import * as pulumi from "@pulumi/pulumi";
import { sharedKey } from "curve25519-js";
import { WireguardReady } from "./wireguardReady";
import assert = require("assert");

interface Peer {
  publicKey: string;
  allowedIPs: string; // TODO: make this an array
  presharedKey?: string;
}

const config = new pulumi.Config();
export const region = aws.config.region;
assert(region);
export const wgPort = config.getNumber("wgPort") || 53; // TODO: randomize
export const sshCidrs = config.getObject<string[]>("sshCidrs");
export const sshPort = config.getNumber("sshPort") || 22;

const ifAddress = config.require("ifAddress");
const privateKey = config.requireSecret("privateKey");
const peers = config.requireObject<Peer[]>("peers");
assert(peers.length > 0, "At least one peer is required");
const STACK = pulumi.getStack();
const domain = config.get("domain");

export const fqdn = domain ? `${STACK}.${domain}` : undefined;

function curve25519PubFromPriv(privBase64: string): string {
  const priv = Buffer.from(privBase64, "base64");
  let _9 = new Uint8Array(32);
  _9[0] = 9;
  return Buffer.from(sharedKey(priv, _9)).toString("base64");
}

assert.equal(
  curve25519PubFromPriv("SH8Xsdfjql5wWIvne6jyzFb3vAS6045GI6U4mhaYjWI="),
  "RJPdAPUoLN/56U7UrjjlMuxhEIZQBvH51DuNJwM+wXg=",
);

export const publicKey = pulumi.unsecret(
  privateKey.apply((sk) => curve25519PubFromPriv(sk!)),
);

// Set `amiId` to pin the image; otherwise the lookup below floats to whatever Amazon
// published most recently, which silently replaces the instance on every `up`.
const amiId = config.get("amiId");

// Find the latest Amazon Linux 2 AMI for x64, EBS-backed instances.
const ami = aws.ec2.getAmiOutput({
  filters: [
    {
      name: "name",
      values: ["amzn2-ami-kernel-5.10*"],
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

export const imageId = amiId ? pulumi.output(amiId) : ami.id;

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
    // Allow ICMP Path MTU Discovery (RFC 1213) FIXME: narrow this down
    {
      protocol: "icmp",
      fromPort: -1,
      toPort: -1,
      cidrBlocks: ["0.0.0.0/0"],
    },
    ...(sshCidrs?.length
      ? [
          {
            protocol: "tcp",
            fromPort: sshPort,
            toPort: sshPort,
            cidrBlocks: sshCidrs,
          },
        ]
      : []),
  ],
  egress: [
    { protocol: "-1", fromPort: 0, toPort: 0, cidrBlocks: ["0.0.0.0/0"] },
  ],
});

// TODO: make this optional
const keyPair = new aws.ec2.KeyPair("keyPair", {
  publicKey: config.require("sshPublicKey"),
});

function peerConfig(peer: Peer): string {
  assert(peer.publicKey, "Peer must have a public key");
  assert(peer.allowedIPs, "Peer must have allowed IPs");
  return `[Peer]
PublicKey = ${peer.publicKey}
AllowedIPs = ${peer.allowedIPs}
${peer.presharedKey ? `PresharedKey = ${peer.presharedKey}` : ""}
`;
}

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
  },
);

export const secretId = pkSecret.name;

// wireguard-tools for el7, from the EPEL archive (EPEL 7 went EOL 2024-06-30).
// TODO: mirror this RPM to S3, or move to an AMI with WireGuard pre-installed.
const WIREGUARD_TOOLS_RPM =
  "https://archives.fedoraproject.org/pub/archive/epel/7/x86_64/Packages/w/wireguard-tools-1.0.20210914-1.el7.x86_64.rpm";

// Cloud-init script
// NOTE: this only runs once during first boot
// TODO: create AMI with WireGuard pre-installed to speed up boot time
const userData = pulumi.interpolate`#cloud-config
package_update: false # Update apt or yum database on first boot (default: false)
package_upgrade: false # Upgrade existing packages on first boot (default: false)
repo_upgrade: none # Don't upgrade the instance on first boot (default: security)

write_files:
  - path: /etc/wireguard/wg0.conf
    permissions: "0600"
    owner: root
    content: |
      [Interface]
      ListenPort = ${wgPort}
      PrivateKey = REPLACEME
      Address = ${ifAddress}
      PostUp = iptables -A FORWARD -i eth0 -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT ; iptables -A FORWARD -i %i -o eth0 -j ACCEPT ; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
      PostDown = iptables -D FORWARD -i eth0 -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT ; iptables -D FORWARD -i %i -o eth0 -j ACCEPT ; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE
      ${peers.flatMap((peer) => peerConfig(peer).split("\n")).join("\n      ")}

runcmd:
  # WireGuard is built into the amzn2 kernel-5.10 AMI; only the userspace tools are needed.
  # Don't go through amazon-linux-extras/EPEL: EPEL 7 is EOL, its metalink now returns only
  # overseas archive mirrors, and fetching that metadata on a nano hangs for many minutes
  # (and its leftover yum holds /var/run/yum.pid, blocking the next install). The RPM below
  # only needs bash/libc/systemd, all present in the AMI, so install it directly.
  - yum install -y ${WIREGUARD_TOOLS_RPM}
  - export PK=$(aws secretsmanager get-secret-value --region ${region} --secret-id ${
  pkSecret.id
} --query SecretString --output text || wg genkey)
  - echo $PK | wg pubkey > /publickey
  - sed -i "s:REPLACEME:$PK:g" /etc/wireguard/wg0.conf
  - echo "net.ipv4.ip_forward = 1" >> /etc/sysctl.conf
  - sysctl -p
  - systemctl enable --now wg-quick@wg0
`;

// Create a role that can be assumed by EC2 instances TODO: make this optional
const instanceRole = new aws.iam.Role("instance-role", {
  // The ssm-agent is preinstalled in the amzn2 AMI but can't register without this,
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
    // TODO: update a Route53 record on boot
    // {
    //   name: "UpdateRoute53",
    //   policy: pulumi.jsonStringify({
    //     Version: "2012-10-17",
    //     Statement: [
    //       {
    //         Effect: "Allow",
    //         Action: "route53:ChangeResourceRecordSets",
    //         Resource: config.require("route53ZoneArn"),
    //       },
    //     ],
    //   }),
    // }
  ],
});

const instance_profile = new aws.iam.InstanceProfile("instance_profile", {
  role: instanceRole.name,
});

const DURATION_MIN = 2 * 60; // 2 hours

const spotInstance = new aws.ec2.SpotInstanceRequest(
  "spotInstance",
  {
    ami: imageId,
    // blockDurationMinutes: DURATION_MIN, // NOT supported
    iamInstanceProfile: instance_profile.name,
    instanceInitiatedShutdownBehavior: "terminate",
    instanceType: "t3.nano", // TODO: use Spot Fleet to get the cheapest instance type
    keyName: keyPair.keyName,
    spotType: "one-time",
    userData,
    userDataReplaceOnChange: true,
    validUntil: new Date(Date.now() + DURATION_MIN * 60 * 1000).toISOString(),
    vpcSecurityGroupIds: [sg.id],
    waitForFulfillment: true,
  },
  {
    ignoreChanges: ["validUntil"],
  },
);

export const publicIp = spotInstance.publicIp;
export const spotUrn = spotInstance.urn;
export const endpoint = pulumi.interpolate`${fqdn || publicIp}:${wgPort}`;
export const sshUser = pulumi.interpolate`ec2-user@${fqdn || publicIp}`;

// Blocks `pulumi up` until the instance is running and wg-quick@wg0 is confirmed active,
// so a successful deploy actually means "ready for clients", not just "spot request fulfilled".
const wireguardReady = new WireguardReady(
  "wireguard-ready",
  {
    instanceId: spotInstance.spotInstanceId,
    region,
    profile: aws.config.profile,
  },
  { dependsOn: [spotInstance] },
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
      records: [spotInstance.publicDns],
    },
    // { dependsOn: [wireguardReady] },
  );
}

export const tunnelConfigs = peers.map(
  (peer) => pulumi.interpolate`[Interface]
PrivateKey = … # priv key of ${peer.publicKey}
Address = ${peer.allowedIPs}
DNS = 1.1.1.1

[Peer]
PublicKey = ${publicKey}
AllowedIPs = 0.0.0.0/0
Endpoint = ${endpoint}
PersistentKeepalive = 25
`,
);
