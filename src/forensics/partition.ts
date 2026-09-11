// Partition detection + read-only mounting.
//
// OFFLINE ONLY: this module inspects local block devices via `lsblk` / `fdisk`
// and builds mount commands. It makes no network calls.
//
// SAFETY (global constraint #3): any mount built here ALWAYS carries `-o ro`
// (read-only). The functions that build commands are pure and side-effect-free
// by default — they return the command string for inspection; only an explicit
// `execute: true` (with an injectable runner) will actually run it. Tests
// inspect the constructed command string rather than mounting anything.

import { execFileSync } from "node:child_process";

/** A command runner: takes a shell command string, returns its stdout. */
export type CommandRunner = (cmd: string) => string;

/** A partition / device entry discovered by `detectPartitions`. */
export interface PartitionInfo {
  /** Device node, e.g. `/dev/sda1`. */
  device: string;
  /** Human name (from lsblk NAME). */
  name: string;
  /** Reported size (from lsblk SIZE). */
  size: string | null;
  /** Filesystem / type (from lsblk TYPE or FSTYPE). */
  type: string | null;
  /** Current mountpoint, or null if not mounted. */
  mountPoint: string | null;
}

/** Options for `detectPartitions`. */
export interface DetectPartitionsOptions {
  /** Injected command runner (defaults to a real `lsblk` invocation). */
  run?: CommandRunner;
}

/**
 * Read-only partition discovery. Runs `lsblk` against a device (or its
 * partitions) and returns the discovered entries. NEVER mounts anything and
 * NEVER writes to a device — it only reads device metadata.
 *
 * @param device  a device path (e.g. `/dev/sda`) to scope the query to.
 * @param opts    { run? } — inject a command runner to make this testable.
 */
export function detectPartitions(
  device: string,
  opts: DetectPartitionsOptions = {}
): PartitionInfo[] {
  const run = opts.run ?? defaultRunner;
  // Query the tree under `device`, listing only partitions (type "part") plus
  // the root. `-o` picks columns; `-p` gives full device paths in NAME.
  const cmd = `lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT -p ${shellQuote(device)}`;
  let out: string;
  try {
    out = run(cmd);
  } catch {
    // If the scoped query fails (e.g. not a device), fall back to a full listing.
    try {
      out = run("lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT -p");
    } catch {
      return [];
    }
  }
  return parseLsblk(out, device);
}

/** Parse `lsblk -o ... -p` output into {@link PartitionInfo} rows. */
export function parseLsblk(output: string, scopeDevice: string): PartitionInfo[] {
  const rows: PartitionInfo[] = [];
  for (const line of output.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    // `-p` puts the full path in NAME; columns are space-separated but a device
    // path contains no spaces. Split on the first 2 spaces to isolate NAME.
    const parts = trimmed.split(/\s+/);
    const name = parts[0] ?? null;
    if (!name) continue;
    const size = parts[1] ?? null;
    const type = parts[2] ?? null;
    const fstype = parts[3] ?? null;
    const mountPoint = parts[4] ?? null;

    // Only keep the scoped device itself, its partitions, or anything nested
    // under it. An unscoped ("") query returns the whole tree.
    if (scopeDevice && !name.includes(scopeDevice)) continue;

    rows.push({
      device: name,
      name,
      size: size && size !== "-" ? size : null,
      type: type && type !== "-" ? type : fstype && fstype !== "-" ? fstype : null,
      mountPoint: mountPoint && mountPoint !== "-" ? mountPoint : null,
    });
  }
  return rows;
}

/** Options for a read-only mount. */
export interface MountReadOnlyOptions {
  /** The block device (or `/dev/mapper/<name>` for LUKS/LVM) to mount. */
  device: string;
  /** Where to mount it. */
  mountPoint: string;
  /**
   * Whether the device is an LUKS-encrypted volume that must first be opened
   * with `cryptsetup` before it can be mounted.
   */
  luks?: boolean;
  /** LUKS passphrase (only used when `luks` is true). */
  passphrase?: string;
  /**
   * LVM logical volume name (only meaningful when `luks` is also true and the
   * LUKS-opened volume is itself an LVM PV).
   */
  lvm?: boolean;
  /**
   * Execute the built command. Defaults to `false` (safe): the command string
   * is returned without being run, so callers/tests can inspect it.
   */
  execute?: boolean;
  /** Injected runner used only when `execute` is true. */
  run?: CommandRunner;
}

/** The result of {@link mountReadOnly}: the (always read-only) command. */
export interface MountCommand {
  /** The full command line — always contains `-o ro`. */
  command: string;
  /** Whether the command was actually executed. */
  executed: boolean;
}

/**
 * Build a READ-ONLY mount command for a device. The command ALWAYS includes
 * `-o ro` (global constraint #3): a mount built here can never write to the
 * source block device.
 *
 * For LUKS devices the command opens the mapper volume with `cryptsetup` and
 * then mounts it read-only.
 *
 * By default this does NOT execute anything — it returns the command string so
 * it can be inspected. Pass `execute: true` to run it via `opts.run`.
 */
export function mountReadOnly(opts: MountReadOnlyOptions): MountCommand {
  const { device, mountPoint } = opts;
  let command: string;

  if (opts.luks) {
    // LUKS: open the mapper (needs the passphrase), then mount it read-only.
    const mapperName = `recover-${device.replace(/[^a-z0-9]+/gi, "_")}`;
    const open =
      `cryptsetup luksOpen ${shellQuote(device)} ${mapperName}` +
      `${opts.passphrase ? ` --key-file -` : ""}`;
    // LVM: activate the volume group on top of the opened LUKS mapper, then mount.
    const lvmMount = opts.lvm
      ? `&& vgchange -ay ${shellQuote(mapperName)} && mount -o ro /dev/mapper/${mapperName} ${shellQuote(mountPoint)}`
      : `&& mount -o ro /dev/mapper/${mapperName} ${shellQuote(mountPoint)}`;
    command = `${open}${lvmMount}`;
  } else {
    // Plain (or LVM) device: mount read-only directly. `-o ro` is mandatory.
    command = `mount -o ro ${shellQuote(device)} ${shellQuote(mountPoint)}`;
  }

  let executed = false;
  if (opts.execute) {
    const run = opts.run ?? defaultRunner;
    run(command);
    executed = true;
  }
  return { command, executed };
}

/** The default command runner: executes via `sh -c`. */
const defaultRunner: CommandRunner = (cmd: string): string => {
  return execFileSync("sh", ["-c", cmd], { encoding: "utf8" });
};

/** Quote a shell argument to prevent word-splitting / injection. */
function shellQuote(arg: string): string {
  return `'${arg.replace(/'/g, "'\\''")}'`;
}
