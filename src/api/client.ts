/**
 * Central typed Tauri 2 invoke adapter.
 * Enforces contract version 2 envelope, request_id correlation, and typed error handling.
 * Never calls OS APIs directly and never ships mock production telemetry.
 */

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import {
  CONTRACT_VERSION,
  type AppInfoSnapshot,
  type CommandResponse,
  type ErrorBody,
  type MethodMap,
  type MethodName,
} from "./contracts";

export class PulseRustCommandError extends Error {
  public readonly code: ErrorBody["code"];
  public readonly retryable: boolean;

  constructor(err: ErrorBody) {
    super(err.message);
    this.name = "PulseRustCommandError";
    this.code = err.code;
    this.retryable = err.retryable;
  }
}

let reqSeq = 1;

function nextRequestId(): string {
  reqSeq += 1;
  return `ui_${Date.now()}_${reqSeq}`;
}

export type TransportFn = (rawJson: string) => Promise<CommandResponse<unknown>>;

let customTransport: TransportFn | null = null;

/** Test-only transport hook for deterministic frontend unit tests (src/api/AGENTS.md). */
export function setTestTransport(fn: TransportFn | null): void {
  customTransport = fn;
}

export function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    ("__TAURI_INTERNALS__" in window || customTransport !== null)
  );
}

export async function invokeCommand<M extends MethodName>(
  method: M,
  params: MethodMap[M]["params"]
): Promise<MethodMap[M]["result"]> {
  const requestId = nextRequestId();
  const payload = JSON.stringify({
    version: CONTRACT_VERSION,
    request_id: requestId,
    method,
    params,
  });

  let resp: CommandResponse<MethodMap[M]["result"]>;
  if (customTransport) {
    resp = (await customTransport(payload)) as CommandResponse<MethodMap[M]["result"]>;
  } else {
    resp = await invoke<CommandResponse<MethodMap[M]["result"]>>("pulserust_invoke", {
      rawJson: payload,
    });
  }

  if (!resp || typeof resp !== "object" || typeof resp.ok !== "boolean") {
    throw new PulseRustCommandError({
      code: "INTERNAL",
      message: "Invalid response envelope from backend",
      retryable: false,
    });
  }

  if (!resp.ok) {
    throw new PulseRustCommandError(resp.error);
  }
  return resp.result;
}

export async function fetchAppInfo(): Promise<AppInfoSnapshot> {
  return invoke<AppInfoSnapshot>("pulserust_app_info");
}

export async function confirmAppClose(): Promise<void> {
  await invoke<void>("pulserust_confirm_close");
}

export async function onCloseConfirmRequired(handler: () => void): Promise<UnlistenFn> {
  if (!isTauriRuntime() || customTransport) {
    return () => {};
  }
  return listen("pulserust://close-confirm-required", () => handler());
}
