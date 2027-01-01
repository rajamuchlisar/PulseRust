import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const root = path.resolve(process.cwd());

describe("Contract, Capability, and Policy Sync (IPC-003, SEC-020, INS-001)", () => {
  it("synchronizes all 29 methods and 13 error codes between commands-v2.json and src/api/contracts.ts", () => {
    const cmdJson = JSON.parse(
      fs.readFileSync(path.join(root, "contracts/commands-v2.json"), "utf8")
    );
    const tsContracts = fs.readFileSync(
      path.join(root, "src/api/contracts.ts"),
      "utf8"
    );

    const methods: string[] = cmdJson.request_envelope.properties.method.enum;
    expect(methods.length).toBe(29);
    for (const m of methods) {
      expect(tsContracts).toContain(`${m}:`);
    }

    const errorCodes: string[] = cmdJson.result_envelope.error_codes;
    expect(errorCodes.length).toBe(13);
    for (const code of errorCodes) {
      expect(tsContracts).toContain(`"${code}"`);
    }
  });

  it("enforces native window chrome, zero network CSP, and portable-only bundle in tauri.conf.json", () => {
    const conf = JSON.parse(
      fs.readFileSync(path.join(root, "src-tauri/tauri.conf.json"), "utf8")
    );
    expect(conf.productName).toBe("PulseRust");
    expect(conf.app.windows[0].label).toBe("main");
    expect(conf.app.windows[0].decorations).toBe(true);
    expect(conf.app.windows[0].minWidth).toBe(800);
    expect(conf.app.windows[0].minHeight).toBe(600);
    expect(conf.app.security.csp).toContain("connect-src 'none'");
    expect(conf.bundle.active).toBe(false);
  });

  it("enforces minimum main-window-only Tauri capabilities without fs/shell/http/tray", () => {
    const cap = JSON.parse(
      fs.readFileSync(path.join(root, "src-tauri/capabilities/default.json"), "utf8")
    );
    expect(cap.windows).toEqual(["main"]);
    for (const perm of cap.permissions as string[]) {
      expect(perm).not.toMatch(/shell|fs:|http|tray|autostart/i);
    }
  });
});
