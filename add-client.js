#!/usr/bin/env node
// Add a WireGuard client to the currently selected Pulumi stack.
//
//   node add-client.js <name> [--psk] [--no-qr]
//
// - generates the client keypair locally (the private key is never stored anywhere)
// - picks the next free IP in the server's subnet
// - inserts the peer into Pulumi.<stack>.yaml (comments in the file are preserved)
// - prints the client config and a QR code (scan it with the WireGuard mobile app)
//
// Afterwards run `pulumi up` to roll the new peer out (this replaces the instance).
const { execFileSync, spawnSync } = require("child_process");
const fs = require("fs");

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith("--")));
const [name] = args.filter((a) => !a.startsWith("--"));
if (!name || /[\r\n]/.test(name)) {
  console.error("usage: node add-client.js <name> [--psk] [--no-qr]");
  process.exit(1);
}

const run = (cmd, argv, input) =>
  execFileSync(cmd, argv, {
    input,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "inherit"],
  }).trim();

const stack = run("pulumi", ["stack", "--show-name"]);
const file = `Pulumi.${stack}.yaml`;
const ns = "mondoxs2";
const lines = fs.readFileSync(file, "utf8").split("\n");

// Locate the `mondoxs2:peers:` block and the end of its last list item.
const start = lines.findIndex((l) => l.startsWith(`  ${ns}:peers:`));
if (start < 0) throw new Error(`no ${ns}:peers in ${file}`);
let end = start; // index of the last line belonging to the block
for (let i = start + 1; i < lines.length; i++) {
  if (/^ {4,}\S/.test(lines[i])) end = i; // list items and their trailing comments
  else if (lines[i].trim() === "") continue;
  else break;
}
const block = lines.slice(start + 1, end + 1).join("\n");

// Pick the next free address (assumes an IPv4 /24-style layout like 192.168.9.1/24).
const ifAddress = run("pulumi", ["config", "get", "ifAddress"]);
const prefix = ifAddress.split("/")[0].split(".").slice(0, 3).join(".");
const used = new Set(
  [...block.matchAll(/allowedIPs:\s*"?(\d+\.\d+\.\d+\.(\d+))/g)].map((m) =>
    Number(m[2]),
  ),
);
used.add(Number(ifAddress.split("/")[0].split(".")[3]));
let host = 2;
while (used.has(host)) host++;
if (host > 254) throw new Error("subnet is full");
const address = `${prefix}.${host}`;

// Keys
const priv = run("wg", ["genkey"]);
const pub = run("wg", ["pubkey"], priv);
const psk = flags.has("--psk") ? run("wg", ["genpsk"]) : undefined;

// Server details come from the deployed stack's outputs.
const out = (k) => {
  try {
    return run("pulumi", ["stack", "output", k]);
  } catch {
    return undefined;
  }
};
const serverKey = out("publicKey");
const endpoint = out("endpoint");

// Insert the new peer (YAML text edit, so existing comments survive).
const entry = [
  `    - allowedIPs: "${address}/32"`,
  ...(psk ? [`      presharedKey: ${psk}`] : []),
  `      publicKey: ${pub} # ${name}`,
];
lines.splice(end + 1, 0, ...entry);
fs.writeFileSync(file, lines.join("\n"));

const conf = `[Interface]
PrivateKey = ${priv}
Address = ${address}/32
DNS = 1.1.1.1

[Peer]
PublicKey = ${serverKey || "<run `pulumi up`, then see the publicKey output>"}
${psk ? `PresharedKey = ${psk}\n` : ""}AllowedIPs = 0.0.0.0/0
Endpoint = ${endpoint || "<run `pulumi up`, then see the endpoint output>"}
PersistentKeepalive = 25
`;

console.error(`Added "${name}" (${address}) to ${file}.\n`);
console.log(conf);

if (!flags.has("--no-qr")) {
  const qr = spawnSync("qrencode", ["-t", "ansiutf8"], { input: conf, stdio: ["pipe", "inherit", "inherit"] });
  if (qr.error) console.error("(install `qrencode` to also get a QR code)");
}

console.error(
  `Save the config now: the private key is not stored anywhere.
Run \`pulumi up\` to deploy the new peer (this replaces the instance${
    endpoint && !/^[^:]*[a-z]/i.test(endpoint.split(":")[0]) ? "; with no domain set, the endpoint IP will change, so re-run this for a fresh config" : ""
  }).`,
);
