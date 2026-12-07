import { generateKeyPairSync, randomBytes } from "node:crypto";
import { writeFileSync, existsSync } from "node:fs";

if (existsSync(".dev.vars") && !process.argv.includes("--force")) {
  console.error(".dev.vars already exists. Run with --force to overwrite.");
  process.exit(1);
}

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const priv = privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
const pub = publicKey.export({ type: "spki", format: "der" }).toString("base64");
const admin = randomBytes(24).toString("hex");

writeFileSync(".dev.vars", `PRIVATE_KEY=${priv}\nPUBLIC_KEY=${pub}\nADMIN_KEY=${admin}\n`);
console.log("Wrote .dev.vars");
console.log(`Admin key: ${admin}`);
