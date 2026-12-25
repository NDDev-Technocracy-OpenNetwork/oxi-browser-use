// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";
import { createConnection } from "node:net";
import type { BridgeAction, BridgeRequest, BridgeResponse } from "./types.ts";

const VALID_ACTIONS = new Set<BridgeAction>([
  "tools",
  "list_tools",
  "execute",
  "call_tool",
  "shutdown",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readFlag(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) {
    return undefined;
  }
  return args[idx + 1];
}

/**
 * Send one single-line JSON request to a bridge Unix domain socket and return its parsed response.
 */
export async function sendBridgeRequest(
  socketPath: string,
  request: BridgeRequest,
  timeoutMs = 120_000,
): Promise<BridgeResponse> {
  return await new Promise<BridgeResponse>((resolve, reject) => {
    let settled = false;
    let buffer = "";

    const socket = createConnection({ path: socketPath });
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        socket.destroy();
        reject(new Error(`bridge request timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    const finishOk = (resp: BridgeResponse): void => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        socket.end();
        resolve(resp);
      }
    };

    const finishErr = (err: Error): void => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        reject(err);
      }
    };

    socket.on("connect", () => {
      socket.write(`${JSON.stringify(request)}\n`);
    });

    socket.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      const nl = buffer.indexOf("\n");
      if (nl === -1) {
        return;
      }
      const line = buffer.slice(0, nl).trim();
      try {
        const parsed: unknown = JSON.parse(line);
        if (!isRecord(parsed) || typeof parsed.ok !== "boolean") {
          finishErr(new Error("invalid bridge response payload"));
          return;
        }
        finishOk(parsed as unknown as BridgeResponse);
      } catch (error) {
        finishErr(
          error instanceof Error
            ? new Error(`failed to parse bridge response JSON: ${error.message}`)
            : new Error("failed to parse bridge response JSON"),
        );
      }
    });

    socket.on("error", (err) => {
      finishErr(err instanceof Error ? err : new Error(String(err)));
    });

    socket.on("close", () => {
      if (!settled) {
        finishErr(new Error("bridge socket closed before returning a response"));
      }
    });
  });
}

export async function runBridgeClientCli(argv: readonly string[]): Promise<number> {
  const socketPath = readFlag(argv, "--socket");
  const actionRaw = readFlag(argv, "--action");
  if (socketPath === undefined || socketPath.trim().length === 0) {
    process.stderr.write("error: --socket <path> is required\n");
    return 2;
  }
  if (actionRaw === undefined || !VALID_ACTIONS.has(actionRaw as BridgeAction)) {
    process.stderr.write(
      "error: --action must be one of: tools, list_tools, execute, call_tool, shutdown\n",
    );
    return 2;
  }
  const action = actionRaw as BridgeAction;

  const codeInline = readFlag(argv, "--code");
  const codeFile = readFlag(argv, "--code-file");
  let code = codeInline;
  if (codeFile !== undefined) {
    code = readFileSync(codeFile, "utf8");
  }

  const toolName = readFlag(argv, "--name");
  const argsInline = readFlag(argv, "--args");
  const argsFile = readFlag(argv, "--args-file");
  let parsedArgs: Readonly<Record<string, unknown>> | undefined;
  const rawArgsText = argsFile !== undefined ? readFileSync(argsFile, "utf8") : argsInline;
  if (rawArgsText !== undefined && rawArgsText.trim().length > 0) {
    const parsed: unknown = JSON.parse(rawArgsText);
    if (!isRecord(parsed)) {
      process.stderr.write("error: --args / --args-file must contain a JSON object\n");
      return 2;
    }
    parsedArgs = parsed;
  }

  const timeoutRaw = readFlag(argv, "--timeout-ms");
  const timeoutMs =
    timeoutRaw !== undefined && Number.isFinite(Number.parseInt(timeoutRaw, 10))
      ? Math.max(1_000, Number.parseInt(timeoutRaw, 10))
      : undefined;

  if (action === "execute" && (code === undefined || code.length === 0)) {
    process.stderr.write("error: --code or --code-file is required for --action execute\n");
    return 2;
  }
  if (action === "call_tool" && (toolName === undefined || toolName.trim().length === 0)) {
    process.stderr.write("error: --name is required for --action call_tool\n");
    return 2;
  }

  const request: BridgeRequest = {
    action,
    ...(code !== undefined ? { code } : {}),
    ...(toolName !== undefined ? { name: toolName } : {}),
    ...(parsedArgs !== undefined ? { arguments: parsedArgs } : {}),
    ...(timeoutMs !== undefined ? { timeout_ms: timeoutMs } : {}),
  };

  const clientTimeout = timeoutMs !== undefined ? timeoutMs + 15_000 : 120_000;
  const response = await sendBridgeRequest(socketPath, request, clientTimeout);
  process.stdout.write(`${JSON.stringify(response, null, 2)}\n`);
  return 0;
}

if (import.meta.main) {
  runBridgeClientCli(process.argv.slice(2))
    .then((exitCode) => {
      if (exitCode !== 0) {
        process.exit(exitCode);
      }
    })
    .catch((error: unknown) => {
      const msg = error instanceof Error ? error.message : String(error);
      process.stderr.write(`bridge client failed: ${msg}\n`);
      process.exit(1);
    });
}
