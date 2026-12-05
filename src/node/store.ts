/**
 * Where registrations are kept between tool calls:
 * `<home>/registrations/<entryDigest>/{record.json, statement.cose, receipt.cose}`.
 *
 * The statement and receipt live on disk so tools can hand back paths
 * rather than megabytes of base64, and so `@forestrie/mcp-verify` (which
 * takes `{path}` inputs) can be pointed straight at them. The record is
 * the caller's evidence of what was registered where; nothing here is
 * secret.
 *
 * The signed statement is saved BEFORE it is sent (`state: "signed"`), so a
 * failure after canopy has accepted it never loses the handle: the status
 * URL is derived from the entry-digest, and check_registration can still
 * find it. Every filesystem failure is a `StoreError` with a code.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export interface RegistrationRecord {
  entryDigest: string;
  /** "signed": saved, not (yet) known to be accepted. "accepted": canopy answered 303. */
  state: "signed" | "accepted";
  /** From canopy's 303; absent until accepted. */
  statusUrl?: string;
  baseUrl: string;
  rootLogId: string;
  logId: string;
  contentType: string;
  issuer: string;
  subject: string;
  signedAt: string;
  acceptedAt?: string;
  /** When check_registration first saw it pending; bounds the wait. */
  firstPendingAt?: string;
  entryId?: string;
  massifHeight?: number;
  receiptUrl?: string;
  sealedAt?: string;
}

export class StoreError extends Error {
  constructor(
    readonly code: "unknown_registration" | "corrupt_record" | "store_failed",
    message: string,
  ) {
    super(message);
  }
}

const HASH = /^[0-9a-f]{64}$/;

function io<T>(what: string, run: () => T): T {
  try {
    return run();
  } catch (err) {
    throw new StoreError(
      "store_failed",
      `${what}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
}

function isRecord(v: unknown): v is RegistrationRecord {
  const r = v as Partial<RegistrationRecord> | null;
  return (
    typeof r === "object" &&
    r !== null &&
    typeof r.entryDigest === "string" &&
    HASH.test(r.entryDigest) &&
    (r.state === "signed" || r.state === "accepted") &&
    typeof r.baseUrl === "string" &&
    typeof r.rootLogId === "string" &&
    typeof r.logId === "string" &&
    (r.statusUrl === undefined || typeof r.statusUrl === "string") &&
    (r.receiptUrl === undefined || typeof r.receiptUrl === "string") &&
    (r.entryId === undefined || /^[0-9a-f]{32}$/.test(r.entryId))
  );
}

export class RegistrationStore {
  constructor(readonly root: string) {}

  dir(entryDigest: string): string {
    if (!HASH.test(entryDigest))
      throw new StoreError(
        "unknown_registration",
        `entryDigest must be 64 lowercase hex characters (the entry-digest register_statement returned)`,
      );
    return join(this.root, "registrations", entryDigest);
  }

  statementPath(entryDigest: string): string {
    return join(this.dir(entryDigest), "statement.cose");
  }

  receiptPath(entryDigest: string): string {
    return join(this.dir(entryDigest), "receipt.cose");
  }

  saveStatement(record: RegistrationRecord, statement: Uint8Array): void {
    io(`cannot save the signed statement under ${this.root}`, () => {
      mkdirSync(this.dir(record.entryDigest), {
        recursive: true,
        mode: 0o700,
      });
      writeFileSync(this.statementPath(record.entryDigest), statement);
    });
    this.saveRecord(record);
  }

  saveRecord(record: RegistrationRecord): void {
    io(`cannot save the registration record under ${this.root}`, () =>
      writeFileSync(
        join(this.dir(record.entryDigest), "record.json"),
        JSON.stringify(record, null, 2) + "\n",
      ),
    );
  }

  saveReceipt(entryDigest: string, receipt: Uint8Array): void {
    io(`cannot save the receipt under ${this.root}`, () =>
      writeFileSync(this.receiptPath(entryDigest), receipt),
    );
  }

  load(entryDigest: string): RegistrationRecord {
    const path = join(this.dir(entryDigest), "record.json");
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT")
        throw new StoreError(
          "unknown_registration",
          `no registration ${entryDigest} in ${this.root}: register_statement records each registration there`,
        );
      throw new StoreError(
        "store_failed",
        `cannot read ${path}: ${(err as Error).message}`,
      );
    }
    let record: unknown;
    try {
      record = JSON.parse(text);
    } catch {
      record = undefined;
    }
    if (!isRecord(record) || record.entryDigest !== entryDigest)
      throw new StoreError(
        "corrupt_record",
        `${path} is not a registration record for ${entryDigest}`,
      );
    return record;
  }

  readStatement(entryDigest: string): Uint8Array {
    return io(
      `cannot read the signed statement for ${entryDigest}`,
      () => new Uint8Array(readFileSync(this.statementPath(entryDigest))),
    );
  }

  /** The saved receipt, or `undefined` when there is none yet. */
  readReceipt(entryDigest: string): Uint8Array | undefined {
    try {
      return new Uint8Array(readFileSync(this.receiptPath(entryDigest)));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw new StoreError(
        "store_failed",
        `cannot read the receipt for ${entryDigest}: ${(err as Error).message}`,
      );
    }
  }
}
