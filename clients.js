#!/usr/bin/env node
const { execFileSync, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const { parseArgs } = require("node:util");
const {
  SSMClient,
  GetParameterCommand,
  GetParametersByPathCommand,
  PutParameterCommand,
  DeleteParameterCommand,
  SendCommandCommand,
  GetCommandInvocationCommand,
} = require("@aws-sdk/client-ssm");
const { fromIni } = require("@aws-sdk/credential-providers");

function run(command, args, input) {
  return execFileSync(command, args, {
    input,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
  }).trim();
}

function ipNumber(ip) {
  const parts = ip.split(".").map(Number);
  if (
    !/^\d+\.\d+\.\d+\.\d+$/.test(ip) ||
    parts.some((n) => n > 255) ||
    parts.join(".") !== ip
  )
    throw new Error("Expected an IPv4 address");
  return parts.reduce((n, part) => n * 256 + part, 0);
}

function ipString(ip) {
  return [24, 16, 8, 0].map((shift) => (ip >>> shift) & 255).join(".");
}

function subnet(cidr) {
  const [ip, prefixText] = cidr.split("/");
  const prefix = Number(prefixText);
  if (!prefixText || !Number.isInteger(prefix) || prefix < 1 || prefix > 30)
    throw new Error("Expected an IPv4 server CIDR with room for clients");
  const server = ipNumber(ip);
  const size = 2 ** (32 - prefix);
  const start = Math.floor(server / size) * size;
  return { server, start, end: start + size - 1 };
}

function validatePeer(peer, network) {
  const [ip, prefix] = peer.allowedIPs.split("/");
  const address = ipNumber(ip);
  if (
    prefix !== "32" ||
    address <= network.start ||
    address >= network.end ||
    address === network.server
  ) {
    throw new Error(
      "Each peer must have a unique /32 address inside the server subnet"
    );
  }
  for (const key of [
    peer.publicKey,
    ...(peer.presharedKey ? [peer.presharedKey] : []),
  ]) {
    if (!/^[A-Za-z0-9+/]{43}=$/.test(key))
      throw new Error("Invalid WireGuard key");
  }
  return ipString(address);
}

function nextAddress(network, peers) {
  const used = new Set(peers.map((p) => ipNumber(p.allowedIPs.split("/")[0])));
  used.add(network.server);
  for (let address = network.start + 1; address < network.end; address++) {
    if (!used.has(address)) return `${ipString(address)}/32`;
  }
  throw new Error("Subnet is full");
}

function makeConfig(peer, privateKey, serverKey, endpoint) {
  return `[Interface]\nPrivateKey = ${privateKey}\nAddress = ${
    peer.allowedIPs
  }\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = ${serverKey}\n${
    peer.presharedKey ? `PresharedKey = ${peer.presharedKey}\n` : ""
  }AllowedIPs = 0.0.0.0/0\nEndpoint = ${endpoint}\nPersistentKeepalive = 25\n`;
}

function usage() {
  console.log(
    `Usage: node clients.js <command> [name or IP] [--stack canada]\n\n  init                 Import existing Pulumi peers once (before first deployment)\n  list                 List configured clients\n  add NAME             Generate keys, save config, show QR, and register a client\n  rotate NAME_OR_IP    Generate a replacement key/config for an existing client\n  remove NAME_OR_IP    Revoke a client\n  sync                 Apply the current peer store immediately\n\nFor add and rotate: --output FILE, --psk, --no-qr\nEach generated .conf is saved locally with owner-only permissions.`
  );
}

async function main(argv = process.argv.slice(2)) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      stack: { type: "string", short: "s" },
      output: { type: "string", short: "o" },
      psk: { type: "boolean" },
      "no-qr": { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });
  const [command, selector] = positionals;
  if (values.help || !command) return usage();
  if (!["init", "list", "add", "rotate", "remove", "sync"].includes(command))
    throw new Error("Unknown command; use --help");
  if (
    positionals.length !==
    (["add", "rotate", "remove"].includes(command) ? 2 : 1)
  )
    throw new Error("Incorrect arguments; use --help");
  if (command === "add" && !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(selector))
    throw new Error(
      "Use a client name of 1–64 letters, numbers, dots, underscores or hyphens"
    );
  const stackArgs = values.stack ? ["--stack", values.stack] : [];
  const pulumi = (...args) => run("pulumi", [...args, ...stackArgs]);
  const stack = pulumi("stack", "--show-name").split("/").pop();
  const config = JSON.parse(pulumi("config", "--json"));
  const setting = (name) => config[name]?.value;
  const address = setting("mondoxs2:ifAddress");
  if (!address) throw new Error("Stack is missing mondoxs2:ifAddress");
  const network = subnet(address);
  const region = setting("aws:region");
  if (!region) throw new Error("Stack is missing aws:region");
  const profile = setting("aws:profile");
  const path = `/mondoxs2/${stack}/peers`;
  const marker = `${path}-initialized`;
  const ssm = new SSMClient({
    region,
    credentials: profile ? fromIni({ profile }) : undefined,
  });
  const send = (c) => ssm.send(c);
  const initialized = async () => {
    try {
      await send(new GetParameterCommand({ Name: marker }));
      return true;
    } catch (err) {
      if (err.name !== "ParameterNotFound") throw err;
      return false;
    }
  };
  async function list() {
    const peers = [];
    let token;
    do {
      const result = await send(
        new GetParametersByPathCommand({
          Path: path,
          WithDecryption: true,
          NextToken: token,
        })
      );
      for (const parameter of result.Parameters || []) {
        const peer = JSON.parse(parameter.Value);
        if (parameter.Name !== `${path}/${validatePeer(peer, network)}`)
          throw new Error("Peer address does not match its parameter");
        peers.push(peer);
      }
      token = result.NextToken;
    } while (token);
    return peers.sort(
      (a, b) =>
        ipNumber(a.allowedIPs.split("/")[0]) -
        ipNumber(b.allowedIPs.split("/")[0])
    );
  }
  function put(peer, overwrite = false) {
    return send(
      new PutParameterCommand({
        Name: `${path}/${validatePeer(peer, network)}`,
        Type: "SecureString",
        Value: JSON.stringify(peer),
        Overwrite: overwrite,
      })
    );
  }
  if (command === "init") {
    if (await initialized())
      return console.error(`Peer store for ${stack} already initialized`);
    const legacy = config["mondoxs2:peers"]
      ? JSON.parse(pulumi("config", "get", "peers"))
      : [];
    // Preserve human-readable names from the existing YAML comments when available.
    const localYaml = fs.existsSync(`Pulumi.${stack}.yaml`)
      ? fs.readFileSync(`Pulumi.${stack}.yaml`, "utf8")
      : "";
    const names = new Map(
      [
        ...localYaml.matchAll(
          /^\s*publicKey:\s*["']?([A-Za-z0-9+/]{43}=)["']?\s+#\s*(.+)$/gm
        ),
      ].map((m) => [m[1], m[2].trim()])
    );
    const existing = await list();
    const seenKeys = new Set();
    const seenIPs = new Set();
    for (const peer of legacy) {
      const ip = validatePeer(peer, network);
      if (seenKeys.has(peer.publicKey) || seenIPs.has(ip))
        throw new Error("Duplicate legacy peer");
      seenKeys.add(peer.publicKey);
      seenIPs.add(ip);
      const current = existing.find((p) => p.allowedIPs === peer.allowedIPs);
      if (
        current &&
        (current.publicKey !== peer.publicKey ||
          current.presharedKey !== peer.presharedKey)
      )
        throw new Error(`Conflicting migrated peer at ${ip}`);
    }
    for (const peer of legacy) {
      if (!existing.some((p) => p.allowedIPs === peer.allowedIPs)) {
        await put({
          ...peer,
          name: names.get(peer.publicKey) || peer.allowedIPs.split("/")[0],
        });
      }
    }
    await send(
      new PutParameterCommand({
        Name: marker,
        Type: "String",
        Value: "1",
        Overwrite: false,
      })
    );
    return console.error(
      `Initialized ${stack} with ${legacy.length} existing clients`
    );
  }
  if (!(await initialized()))
    throw new Error(
      "Peer store is not initialized. Run clients.js init first."
    );
  const outputs = () => JSON.parse(pulumi("stack", "output", "--json"));
  async function sync() {
    try {
      const id = outputs().instanceId;
      if (!id) throw new Error("No deployed instance ID");
      const result = await send(
        new SendCommandCommand({
          InstanceIds: [id],
          DocumentName: "AWS-RunShellScript",
          Parameters: { commands: ["systemctl start mondoxs-sync.service"] },
        })
      );
      const commandId = result.Command.CommandId;
      for (let attempt = 0; attempt < 20; attempt++) {
        await new Promise((resolve) => setTimeout(resolve, 1500));
        try {
          const invocation = await send(
            new GetCommandInvocationCommand({
              CommandId: commandId,
              InstanceId: id,
            })
          );
          if (invocation.Status === "Success")
            return console.error("WireGuard configuration synchronized.");
          if (!["Pending", "InProgress", "Delayed"].includes(invocation.Status))
            throw new Error("SSM command " + invocation.Status);
        } catch (err) {
          if (err.name !== "InvocationDoesNotExist") throw err;
        }
      }
      throw new Error("SSM command still pending");
    } catch (err) {
      console.error(
        `Immediate synchronization unavailable (${err.message}). The server will retry automatically.`
      );
      if (command === "sync") process.exitCode = 1;
    }
  }
  if (command === "sync") return sync();
  const peers = await list();
  if (command === "list") {
    console.table(
      peers.map(({ name, allowedIPs, publicKey, presharedKey }) => ({
        name,
        address: allowedIPs,
        publicKey,
        psk: Boolean(presharedKey),
      }))
    );
    return;
  }
  const matches = peers.filter(
    (p) =>
      p.name === selector ||
      p.allowedIPs === selector ||
      p.allowedIPs.split("/")[0] === selector
  );
  if (command !== "add" && matches.length !== 1)
    throw new Error("Specify a unique client name or IP from clients.js list");
  if (command === "remove") {
    await send(
      new DeleteParameterCommand({
        Name: `${path}/${validatePeer(matches[0], network)}`,
      })
    );
    console.error(
      `Removed from peer store: ${matches[0].name} (${matches[0].allowedIPs})`
    );
    return sync();
  }
  if (command === "add" && matches.length)
    throw new Error("Client already exists. Use rotate to replace its key.");
  const deployed = outputs();
  const domain = setting("mondoxs2:domain");
  const endpoint = domain
    ? `${stack}.${domain}:${setting("mondoxs2:wgPort") || 53}`
    : deployed.endpoint;
  if (!endpoint)
    throw new Error(
      "Deploy the stack first or configure a DNS domain to generate clients while offline"
    );
  const serverKey =
    deployed.publicKey ||
    run("wg", ["pubkey"], pulumi("config", "get", "privateKey") + "\n");
  const privateKey = run("wg", ["genkey"]);
  const peer = {
    name: command === "add" ? selector : matches[0].name,
    allowedIPs:
      command === "add" ? nextAddress(network, peers) : matches[0].allowedIPs,
    publicKey: run("wg", ["pubkey"], privateKey + "\n"),
    ...(values.psk || matches[0]?.presharedKey
      ? { presharedKey: run("wg", ["genpsk"]) }
      : {}),
  };
  const conf = makeConfig(peer, privateKey, serverKey, endpoint);
  const file =
    values.output ||
    `${stack}-${peer.name.replace(/[^a-zA-Z0-9._-]/g, "_")}${
      command === "rotate" ? "-rotated" : ""
    }.conf`;
  // Write the only copy of the private key before committing the peer. Never overwrite it.
  fs.writeFileSync(file, conf, { mode: 0o600, flag: "wx" });
  try {
    await put(peer, command === "rotate");
  } catch (err) {
    console.error(
      `Registration did not complete. Your generated config is saved in ${file}; check the peer list before retrying.`
    );
    throw err;
  }
  console.log(conf.trimEnd());
  console.error(`Saved ${file} (${peer.allowedIPs}). Keep this file private.`);
  if (!values["no-qr"]) {
    const qr = spawnSync("qrencode", ["-t", "ansiutf8"], {
      input: conf,
      stdio: ["pipe", process.stderr, process.stderr],
    });
    if (qr.error || qr.status !== 0)
      console.error("QR unavailable; import the saved .conf file instead.");
  }
  await sync();
}

function cli(args) {
  main(args).catch((err) => {
    // execFileSync errors include captured stdout/stderr, which may contain keys.
    console.error(
      err.status !== undefined
        ? `Command failed (exit ${err.status}). Verify your AWS/Pulumi login and installed tools.`
        : err.message
    );
    process.exitCode = 1;
  });
}

if (require.main === module) cli();
module.exports = { cli, main, subnet, nextAddress, validatePeer, makeConfig };
