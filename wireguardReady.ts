import * as pulumi from "@pulumi/pulumi";
import {
  DescribeInstanceStatusCommand,
  EC2Client,
} from "@aws-sdk/client-ec2";
import {
  GetCommandInvocationCommand,
  InvocationDoesNotExist,
  SendCommandCommand,
  SSMClient,
} from "@aws-sdk/client-ssm";
import { fromIni } from "@aws-sdk/credential-providers";

interface WireguardReadyInputs {
  instanceId: string;
  region: string;
  profile?: string;
  timeoutSeconds?: number;
  pollIntervalSeconds?: number;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function pollUntil(
  description: string,
  deadline: number,
  intervalMs: number,
  check: () => Promise<boolean>,
): Promise<void> {
  for (;;) {
    if (await check()) return;
    if (Date.now() >= deadline) {
      throw new Error(`Timed out waiting for ${description}`);
    }
    await sleep(intervalMs);
  }
}

// Waits for the instance to be running and for both EC2 status checks to pass.
async function waitForInstanceRunning(
  ec2: EC2Client,
  instanceId: string,
  deadline: number,
  intervalMs: number,
): Promise<void> {
  await pollUntil(
    `instance ${instanceId} to be running with passing status checks`,
    deadline,
    intervalMs,
    async () => {
      const res = await ec2.send(
        new DescribeInstanceStatusCommand({ InstanceIds: [instanceId] }),
      );
      const status = res.InstanceStatuses?.[0];
      return (
        status?.InstanceState?.Name === "running" &&
        status.InstanceStatus?.Status === "ok" &&
        status.SystemStatus?.Status === "ok"
      );
    },
  );
}

// Runs a shell command on the instance via SSM (the ssm-agent is preinstalled on the amzn2
// AMI and the instance role already grants AmazonSSMManagedInstanceCore, see index.ts) to
// confirm wg-quick actually brought the WireGuard interface up, rather than just guessing
// from elapsed time since boot.
async function waitForWireguardUp(
  ssm: SSMClient,
  instanceId: string,
  deadline: number,
  intervalMs: number,
): Promise<void> {
  await pollUntil(
    `wg-quick@wg0 to become active on instance ${instanceId} (via SSM)`,
    deadline,
    intervalMs,
    async () => {
      let commandId: string;
      try {
        const sent = await ssm.send(
          new SendCommandCommand({
            InstanceIds: [instanceId],
            DocumentName: "AWS-RunShellScript",
            Parameters: {
              commands: [
                "systemctl is-active --quiet wg-quick@wg0 && wg show wg0 >/dev/null",
              ],
            },
          }),
        );
        commandId = sent.Command?.CommandId!;
      } catch {
        // SSM agent may not have registered with the service yet.
        return false;
      }

      // The invocation record isn't queryable immediately after SendCommand returns.
      await sleep(2000);

      for (let attempt = 0; attempt < 5; attempt++) {
        try {
          const inv = await ssm.send(
            new GetCommandInvocationCommand({
              CommandId: commandId,
              InstanceId: instanceId,
            }),
          );
          if (inv.Status === "Success") return true;
          if (
            inv.Status === "Failed" ||
            inv.Status === "Cancelled" ||
            inv.Status === "TimedOut"
          ) {
            return false;
          }
          // Pending/InProgress/Delayed: keep polling this same invocation.
          await sleep(intervalMs);
        } catch (e) {
          if (e instanceof InvocationDoesNotExist) {
            await sleep(1000);
            continue;
          }
          throw e;
        }
      }
      return false;
    },
  );
}

class WireguardReadyProvider implements pulumi.dynamic.ResourceProvider {
  async diff(
    _id: pulumi.ID,
    olds: WireguardReadyInputs,
    news: WireguardReadyInputs,
  ): Promise<pulumi.dynamic.DiffResult> {
    // Only instanceId matters: a new instance (e.g. after userDataReplaceOnChange) needs
    // re-verification. Changing the timeout/poll knobs shouldn't force a recheck.
    const changes = olds.instanceId !== news.instanceId;
    return { changes, replaces: changes ? ["instanceId"] : [] };
  }

  async create(
    inputs: WireguardReadyInputs,
  ): Promise<pulumi.dynamic.CreateResult> {
    const {
      instanceId,
      region,
      profile,
      timeoutSeconds = 300,
      pollIntervalSeconds = 10,
    } = inputs;

    const credentials = profile ? fromIni({ profile }) : undefined;
    const ec2 = new EC2Client({ region, credentials });
    const ssm = new SSMClient({ region, credentials });
    const intervalMs = pollIntervalSeconds * 1000;

    await waitForInstanceRunning(
      ec2,
      instanceId,
      Date.now() + timeoutSeconds * 1000,
      intervalMs,
    );
    await waitForWireguardUp(
      ssm,
      instanceId,
      Date.now() + timeoutSeconds * 1000,
      intervalMs,
    );

    return {
      id: instanceId,
      outs: { ...inputs, ready: true, readyAt: new Date().toISOString() },
    };
  }
}

export interface WireguardReadyArgs {
  instanceId: pulumi.Input<string>;
  region: pulumi.Input<string>;
  profile?: pulumi.Input<string>;
  timeoutSeconds?: pulumi.Input<number>;
  pollIntervalSeconds?: pulumi.Input<number>;
}

// Blocks `pulumi up` until the given EC2 instance is running, has passed its status
// checks, and its wg-quick@wg0 service is confirmed active — i.e. it's actually ready
// to receive WireGuard clients, not just "spot request fulfilled".
export class WireguardReady extends pulumi.dynamic.Resource {
  public readonly instanceId!: pulumi.Output<string>;
  public readonly ready!: pulumi.Output<boolean>;
  public readonly readyAt!: pulumi.Output<string>;

  constructor(
    name: string,
    args: WireguardReadyArgs,
    opts?: pulumi.CustomResourceOptions,
  ) {
    super(
      new WireguardReadyProvider(),
      name,
      { ...args, ready: undefined, readyAt: undefined },
      opts,
    );
  }
}
