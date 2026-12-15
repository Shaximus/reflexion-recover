/**
 * Task 7 walkthrough fixture generator (temporary — deleted after use).
 * Every value mirrors a pinned test recipe; see comments per fixture.
 */
import { mnemonicToSeedSync } from "bip39";
import { secp256k1 } from "@noble/curves/secp256k1";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { deriveAddresses } from "../src/seed-recover/derive.js";
import { makeProfile } from "../tests/unit/profile-factory.js";

const SESSION = join(process.cwd(), ".ui-session");
const ORACLE = "fortune balcony kiss bottom dream obey repair legal actress hurdle offer dry";
const PASSPHRASE = "MirrorBreak77#"; // recovery-suite.test.ts
const BRAIN_PASSPHRASE = "correct horse battery staple"; // brain-wallet.test.ts vector
const WIF = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"; // key-forensics.test.ts G2

// 1. Oracle cosmos address derived WITH the chosen passphrase — the
// passphrase-crack page's address oracle (recovery-suite.test.ts compose).
const passphrasedCosmos = deriveAddresses(mnemonicToSeedSync(ORACLE, PASSPHRASE), "cosmos", 1)[0]?.address;
console.log("PASSPHRASED_COSMOS =", passphrasedCosmos);

// 2. Direct-guess profiles for the two crack pages.
mkdirSync(join(SESSION, "ui", "profiles"), { recursive: true });
writeFileSync(
  join(SESSION, "ui", "profiles", "m3-passphrase-mirrorbreak.json"),
  JSON.stringify(makeProfile({ direct_guesses: [PASSPHRASE] }), null, 2)
);
writeFileSync(
  join(SESSION, "ui", "profiles", "m3-brain-battery-staple.json"),
  JSON.stringify(makeProfile({ direct_guesses: [BRAIN_PASSPHRASE] }), null, 2)
);

// 3. Damaged WIF: 1-mask damage exactly as key-forensics.test.ts builds it.
const damaged = WIF.slice(0, 26) + "?" + WIF.slice(27);
console.log("DAMAGED_WIF =", damaged);

// 4. Reused-nonce signatures (d=1, k=7, z1=111, z2=222 + pubkey row) —
// key-forensics.test.ts nonce-reuse construction.
const N = secp256k1.CURVE.n;
function pow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}
const d = 1n;
const k = 7n;
const z1 = 111n;
const z2 = 222n;
const r = BigInt("0x" + Buffer.from(secp256k1.getPublicKey(k, true).subarray(0, 32)).toString("hex"));
const kInv = pow(k, N - 2n, N);
const s1 = (kInv * ((z1 + r * d) % N)) % N;
const s2 = (kInv * ((z2 + r * d) % N)) % N;
const pk = Buffer.from(secp256k1.getPublicKey(d, true)).toString("hex");
const sigDir = join(SESSION, "ui", "fixtures", "nonce-reuse");
mkdirSync(sigDir, { recursive: true });
writeFileSync(
  join(sigDir, "sigs.json"),
  JSON.stringify([
    { z: z1.toString(16), r: r.toString(16), s: s1.toString(16), pubkey: pk },
    { z: z2.toString(16), r: r.toString(16), s: s2.toString(16), pubkey: pk },
  ])
);
console.log("SIGS =", join(sigDir, "sigs.json"));

// 5. Solana golden-vector keypair.json (solana.test.ts).
const GOLDEN_SECRET64 = Buffer.from(
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
    "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
  "hex"
);
const solDir = join(SESSION, "ui", "fixtures", "solana");
mkdirSync(solDir, { recursive: true });
writeFileSync(join(solDir, "keypair.json"), JSON.stringify(Array.from(GOLDEN_SECRET64)));
console.log("KEYPAIR =", join(solDir, "keypair.json"));

// 6. Artifacts input: shell-history with the oracle mnemonic (scan-jobs.test.ts).
const artDir = join(SESSION, "ui", "fixtures", "artifacts-input");
mkdirSync(artDir, { recursive: true });
writeFileSync(join(artDir, ".bash_history"), `ls\nssh ark@localhost\n# ${ORACLE}\n`);
console.log("ARTIFACTS_INPUT =", artDir);

// 7. Forensics image: oracle mnemonic + WIF + electrum JSON block (scan-jobs.test.ts).
const electrum = Buffer.from(
  JSON.stringify({ wallet_type: "standard", keystore: { type: "bip32", seed_encrypted: true } }),
  "utf8"
);
const foreDir = join(SESSION, "ui", "fixtures", "forensics-input");
mkdirSync(foreDir, { recursive: true });
writeFileSync(
  join(foreDir, "image.bin"),
  Buffer.concat([
    Buffer.from("garbage prefix "),
    Buffer.from(ORACLE, "utf8"),
    Buffer.from(" tail "),
    Buffer.from(WIF, "utf8"),
    Buffer.from(" tail2 "),
    electrum,
  ])
);
console.log("FORENSICS_IMAGE =", join(foreDir, "image.bin"));
console.log("fixtures written");