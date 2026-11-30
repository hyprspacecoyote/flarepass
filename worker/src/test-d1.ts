import fs from "node:fs";
import path from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { fileURLToPath } from "node:url";
import type { Env } from "./types.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS_DIR = path.resolve(__dirname, "../migrations");

const MIGRATION_0001 = fs.readFileSync(path.join(MIGRATIONS_DIR, "0001_init.sql"), "utf8");
const MIGRATION_0002 = fs.readFileSync(path.join(MIGRATIONS_DIR, "0002_attachments.sql"), "utf8");

function returnsRows(sql: string): boolean {
  return /^\s*(SELECT|PRAGMA|WITH)\b/i.test(sql) || /\bRETURNING\b/i.test(sql);
}

class SqlitePreparedStatement {
  private boundParams: SQLInputValue[] = [];

  constructor(
    private readonly db: DatabaseSync,
    private readonly sql: string,
  ) {}

  bind(...values: unknown[]): SqlitePreparedStatement {
    const next = new SqlitePreparedStatement(this.db, this.sql);
    next.boundParams = values.map((v) => {
      if (v === undefined || v === null) return null;
      if (typeof v === "boolean") return v ? 1 : 0;
      return v as SQLInputValue;
    });
    return next;
  }

  executeSync(): { results: Record<string, unknown>[]; success: true; meta: { changes: number } } {
    const stmt = this.db.prepare(this.sql);
    if (returnsRows(this.sql)) {
      const rawRows = stmt.all(...this.boundParams) as Record<string, unknown>[];
      const rows = rawRows.map((r) => ({ ...r }));
      return {
        results: rows,
        success: true,
        meta: { changes: rows.length },
      };
    }
    const res = stmt.run(...this.boundParams);
    return {
      results: [],
      success: true,
      meta: { changes: Number(res.changes ?? 0) },
    };
  }

  async first<T = unknown>(colName?: string): Promise<T | null> {
    const { results } = this.executeSync();
    const row = results[0];
    if (!row) return null;
    if (colName !== undefined) {
      return (row[colName] ?? null) as T | null;
    }
    return row as T;
  }

  async all<T = Record<string, unknown>>(): Promise<{
    results: T[];
    success: true;
    meta: { changes: number };
  }> {
    const res = this.executeSync();
    return { results: res.results as T[], success: true, meta: res.meta };
  }

  async run(): Promise<{ results: unknown[]; success: true; meta: { changes: number } }> {
    return this.executeSync();
  }
}

/** Faithful in-memory SQLite D1 adapter executing the exact production Flarepass D1 migrations. */
export class SqliteD1Database {
  readonly db: DatabaseSync;

  constructor() {
    this.db = new DatabaseSync(":memory:");
    this.db.exec(MIGRATION_0001);
    this.db.exec(MIGRATION_0002);
  }

  prepare(sql: string): SqlitePreparedStatement {
    return new SqlitePreparedStatement(this.db, sql);
  }

  async batch<T = unknown>(
    statements: SqlitePreparedStatement[],
  ): Promise<Array<{ results: T[]; success: true; meta: { changes: number } }>> {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const out: Array<{ results: T[]; success: true; meta: { changes: number } }> = [];
      for (const stmt of statements) {
        const res = stmt.executeSync();
        out.push({ results: res.results as T[], success: true, meta: res.meta });
      }
      this.db.exec("COMMIT");
      return out;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  close(): void {
    this.db.close();
  }
}

export function createTestEnv(overrides?: Partial<Env>): { env: Env; sqlite: SqliteD1Database } {
  const sqlite = new SqliteD1Database();
  const env: Env = {
    VAULT_DB: sqlite as unknown as D1Database,
    SETUP_TOKEN: "test-setup-token-0123456789abcdef",
    ...overrides,
  };
  return { env, sqlite };
}
