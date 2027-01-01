import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const outDir = path.join(root, "evidence", "build-provenance");
fs.mkdirSync(outDir, { recursive: true });

// Extract pinned npm packages from package-lock.json
const npmLock = JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8"));
const npmComponents = Object.entries(npmLock.packages || {})
  .filter(([k]) => k.startsWith("node_modules/"))
  .map(([k, v]) => ({
    type: "library",
    ecosystem: "npm",
    name: k.replace(/^node_modules\//, ""),
    version: v.version || "unknown",
    license: v.license || "unknown",
  }));

// Extract pinned Rust crates from src-tauri/Cargo.lock
const cargoLockPath = path.join(root, "src-tauri", "Cargo.lock");
const cargoComponents = [];
if (fs.existsSync(cargoLockPath)) {
  const txt = fs.readFileSync(cargoLockPath, "utf8");
  const blocks = txt.split("[[package]]").slice(1);
  for (const b of blocks) {
    const name = b.match(/name = "([^"]+)"/)?.[1];
    const version = b.match(/version = "([^"]+)"/)?.[1];
    if (name && version) {
      cargoComponents.push({
        type: "library",
        ecosystem: "cargo",
        name,
        version,
      });
    }
  }
}

const sbom = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    component: {
      type: "application",
      name: "PulseRust",
      version: "2.0.0",
    },
  },
  components: [...cargoComponents, ...npmComponents],
};

fs.writeFileSync(path.join(outDir, "sbom.cdx.json"), JSON.stringify(sbom, null, 2));
console.log(
  `SBOM written: ${cargoComponents.length} cargo crates + ${npmComponents.length} npm packages -> evidence/build-provenance/sbom.cdx.json`
);

// Compute SHA-256 of portable PulseRust.exe if present
const exeCandidates = [
  path.join(root, "src-tauri", "target", "release", "PulseRust.exe"),
  path.join(root, "src-tauri", "target", "debug", "PulseRust.exe"),
];
for (const exe of exeCandidates) {
  if (fs.existsSync(exe)) {
    const buf = fs.readFileSync(exe);
    const hash = crypto.createHash("sha256").update(buf).digest("hex");
    const rel = path.relative(root, exe);
    const line = `${hash}  ${rel} (${buf.length} bytes)\n`;
    fs.writeFileSync(path.join(outDir, path.basename(path.dirname(exe)) + "_sha256.txt"), line);
    console.log("SHA-256:", line.trim());
  }
}
