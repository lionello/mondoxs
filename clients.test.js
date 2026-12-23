const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const child = require("node:child_process");
const { SSMClient } = require("@aws-sdk/client-ssm");

const key = (n) => Buffer.alloc(32, n).toString("base64");

test("migrate, add, rotate, and revoke without deploying infrastructure", async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "mondoxs-test-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const legacy = [
    { allowedIPs: "192.168.9.2/32", publicKey: key(1), presharedKey: key(2) },
  ];
  const settings = {
    "aws:region": { value: "ca-west-1" },
    "mondoxs2:ifAddress": { value: "192.168.9.1/24" },
    "mondoxs2:domain": { value: "example.test" },
    "mondoxs2:peers": { value: JSON.stringify(legacy) },
  };
  let generated = 3;
  let deployed = {
    publicKey: key(20),
    endpoint: "test.example.test:53",
    instanceId: "i-test",
  };
  t.mock.method(child, "execFileSync", (cmd, args, opts) => {
    if (cmd === "wg") {
      if (args[0] === "pubkey")
        return key(Buffer.from(opts.input.trim(), "base64")[0] + 1);
      return key(generated++ * 2);
    }
    assert.equal(cmd, "pulumi");
    assert.deepEqual(args.slice(-2), ["--stack", "test"]);
    const command = args.slice(0, -2).join(" ");
    if (command === "stack --show-name") return "test";
    if (command === "config --json") return JSON.stringify(settings);
    if (command === "config get peers") return JSON.stringify(legacy);
    if (command === "config get privateKey") return key(19);
    if (command === "stack output --json") return JSON.stringify(deployed);
    throw new Error("Unexpected command " + command);
  });
  const qrCalls = [];
  t.mock.method(child, "spawnSync", (cmd, args, options) => {
    qrCalls.push({ cmd, args, input: options.input });
    return { status: 0 };
  });
  const store = new Map();
  const marker = "/mondoxs2/test/peers-initialized";
  const first = "/mondoxs2/test/peers/192.168.9.2";
  const second = "/mondoxs2/test/peers/192.168.9.3";
  let syncCount = 0;
  t.mock.method(SSMClient.prototype, "send", async (command) => {
    const args = command.input;
    switch (command.constructor.name) {
      case "GetParameterCommand":
        if (!store.has(args.Name))
          throw Object.assign(new Error("missing"), {
            name: "ParameterNotFound",
          });
        return { Parameter: { Value: store.get(args.Name) } };
      case "GetParametersByPathCommand": {
        // Force pagination, including an empty page, to exercise full enumeration.
        const parameters = [...store]
          .filter(([name]) => name.startsWith(args.Path + "/"))
          .map(([Name, Value]) => ({ Name, Value }));
        if (!args.NextToken) return { Parameters: [], NextToken: "second" };
        return { Parameters: parameters };
      }
      case "PutParameterCommand":
        if (args.Name !== marker) assert.equal(args.Type, "SecureString");
        if (store.has(args.Name) && !args.Overwrite)
          throw Object.assign(new Error("exists"), {
            name: "ParameterAlreadyExists",
          });
        store.set(args.Name, args.Value);
        return {};
      case "DeleteParameterCommand":
        store.delete(args.Name);
        return {};
      case "SendCommandCommand":
        syncCount++;
        assert.deepEqual(args.InstanceIds, ["i-test"]);
        assert.deepEqual(args.Parameters.commands, [
          "systemctl start mondoxs-sync.service",
        ]);
        throw new Error("instance temporarily unavailable");
      default:
        throw new Error("Unexpected API call");
    }
  });
  const logs = [];
  t.mock.method(console, "log", (value) => logs.push(value));
  t.mock.method(console, "error", () => {});
  const { main } = require("./clients");
  const run = (...args) => main([...args, "--stack", "test"]);

  await assert.rejects(run("list"), /not initialized/);
  await run("init");
  assert.equal(store.get(marker), "1");
  assert.equal(JSON.parse(store.get(first)).publicKey, legacy[0].publicKey);
  assert.equal(
    JSON.parse(store.get(first)).presharedKey,
    legacy[0].presharedKey
  );

  const config = path.join(directory, "phone.conf");
  await run("add", "phone", "--psk", "--output", config);
  const peer = JSON.parse(store.get(second));
  assert.equal(peer.name, "phone");
  assert.equal(peer.allowedIPs, "192.168.9.3/32");
  assert.equal(peer.privateKey, undefined);
  assert.equal(fs.statSync(config).mode & 0o777, 0o600);
  const text = fs.readFileSync(config, "utf8");
  assert.match(text, /\[Interface\]\nPrivateKey = /);
  assert.ok(text.includes(`PresharedKey = ${peer.presharedKey}`));
  assert.ok(text.includes("Endpoint = test.example.test:53"));
  assert.equal(logs.at(-1), text.trimEnd());
  assert.deepEqual(qrCalls, [
    { cmd: "qrencode", args: ["-t", "ansiutf8"], input: text },
  ]);
  assert.equal(syncCount, 1);
  await assert.rejects(run("add", "phone", "--no-qr"), /already exists/);

  const rotated = path.join(directory, "rotated.conf");
  await run("rotate", "phone", "--no-qr", "--output", rotated);
  assert.notEqual(JSON.parse(store.get(second)).publicKey, peer.publicKey);
  assert.notEqual(
    JSON.parse(store.get(second)).presharedKey,
    peer.presharedKey
  );
  assert.equal(syncCount, 2);
  await run("remove", "phone");
  await run("remove", "192.168.9.2");
  assert.equal(syncCount, 4);
  await run("init");
  assert.deepEqual([...store.keys()], [marker]); // never resurrect revoked legacy peers

  deployed = {}; // infrastructure destroyed; DNS name and key remain configured
  await run(
    "add",
    "offline",
    "--no-qr",
    "--output",
    path.join(directory, "offline.conf")
  );
  assert.equal(JSON.parse(store.get(first)).name, "offline");
  assert.equal(syncCount, 4);
});

test("allocate within the real subnet and reject network, broadcast, and server addresses", () => {
  const { subnet, nextAddress, validatePeer } = require("./clients");
  const network = subnet("10.0.0.5/29");
  assert.equal(
    nextAddress(network, [{ allowedIPs: "10.0.0.1/32" }]),
    "10.0.0.2/32"
  );
  for (const ip of [
    "10.0.0.0/32",
    "10.0.0.5/32",
    "10.0.0.7/32",
    "10.0.0.9/32",
  ]) {
    assert.throws(() =>
      validatePeer({ allowedIPs: ip, publicKey: key(1) }, network)
    );
  }
  assert.throws(
    () => nextAddress(subnet("10.0.0.1/30"), [{ allowedIPs: "10.0.0.2/32" }]),
    /full/
  );
});
