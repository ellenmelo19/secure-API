import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

type SqlValue = string | number | null;

export type UserRole = 'user' | 'admin';

export type UserRecord = {
  id: string;
  emailHmac: string;
  emailEnc: string;
  nameEnc: string;
  passwordHash: string;
  role: UserRole;
  failedAttempts: number;
  lockedUntil: number | null;
  createdAt: number;
};

export type RefreshRecord = {
  id: string;
  userId: string;
  tokenHash: string;
  familyId: string;
  scope: string | null;
  clientId: string | null;
  expiresAt: number;
  revokedAt: number | null;
  createdAt: number;
};

export type OrderRecord = {
  id: string;
  userId: string;
  sku: string;
  quantity: number;
  status: 'created' | 'paid' | 'cancelled';
  createdAt: number;
};

export type OauthClientRecord = {
  id: string;
  name: string;
  secretHash: string;
  redirectUris: string[];
  allowedScopes: string[];
  defaultScope: string;
  createdAt: number;
};

export type OauthCodeRecord = {
  codeHash: string;
  clientId: string;
  userId: string;
  redirectUri: string;
  scope: string;
  state: string;
  codeChallenge: string;
  expiresAt: number;
  usedAt: number | null;
  refreshFamilyId: string | null;
};

export type AuditRecord = {
  id: string;
  at: number;
  type: string;
  actorId: string | null;
  ip: string | null;
  detail: string;
};

export type UploadRecord = {
  id: string;
  userId: string;
  filename: string;
  contentType: string;
  sizeBytes: number;
  status: 'accepted' | 'stored' | 'rejected';
  cdnUrl: string | null;
  createdAt: number;
};

export type IpRecord = {
  ip: string;
  failedAttempts: number;
  lockedUntil: number | null;
};

type UserRow = {
  id: string;
  email_hmac: string;
  email_enc: string;
  name_enc: string;
  password_hash: string;
  role: UserRole;
  failed_attempts: number;
  locked_until: number | null;
  created_at: number;
};

/**
 * Every statement uses bound parameters. Identifiers are fixed in the SQL text.
 */
export class AppDatabase {
  readonly raw: DatabaseSync;

  constructor(filename: string) {
    if (filename !== ':memory:') {
      mkdirSync(dirname(filename), { recursive: true });
    }
    this.raw = new DatabaseSync(filename);
    this.raw.exec('PRAGMA foreign_keys = ON');
    this.raw.exec('PRAGMA busy_timeout = 3000');
    if (filename !== ':memory:') this.raw.exec('PRAGMA journal_mode = WAL');
    this.migrate();
  }

  close(): void {
    this.raw.close();
  }

  ping(): void {
    const row = this.one<{ ok: number }>('SELECT 1 AS ok');
    if (!row || row.ok !== 1) throw new Error('database unavailable');
  }

  withTransaction<T>(fn: () => T): T {
    this.raw.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.raw.exec('COMMIT');
      return result;
    } catch (error) {
      try {
        this.raw.exec('ROLLBACK');
      } catch {
        // The original error is the one the caller needs.
      }
      throw error;
    }
  }

  insertUser(input: {
    id: string;
    emailHmac: string;
    emailEnc: string;
    nameEnc: string;
    passwordHash: string;
    role: UserRole;
    createdAt: number;
  }): void {
    this.run(
      `INSERT INTO users (
        id, email_hmac, email_enc, name_enc, password_hash, role, failed_attempts, locked_until, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?)`,
      [input.id, input.emailHmac, input.emailEnc, input.nameEnc, input.passwordHash, input.role, input.createdAt],
    );
  }

  findUserById(id: string): UserRecord | null {
    const row = this.one<UserRow>('SELECT * FROM users WHERE id = ?', [id]);
    return row ? mapUser(row) : null;
  }

  findUserByEmailHmac(emailHmac: string): UserRecord | null {
    const row = this.one<UserRow>('SELECT * FROM users WHERE email_hmac = ?', [emailHmac]);
    return row ? mapUser(row) : null;
  }

  setFailedAttempts(id: string, attempts: number): void {
    this.run('UPDATE users SET failed_attempts = ? WHERE id = ?', [attempts, id]);
  }

  lockUser(id: string, until: number): void {
    this.run('UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?', [until, id]);
  }

  resetLoginFailures(id: string): void {
    this.run('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [id]);
  }

  getIp(ip: string): IpRecord | null {
    const row = this.one<{ ip: string; failed_attempts: number; locked_until: number | null }>(
      'SELECT ip, failed_attempts, locked_until FROM ip_failures WHERE ip = ?',
      [ip],
    );
    if (!row) return null;
    return { ip: row.ip, failedAttempts: row.failed_attempts, lockedUntil: row.locked_until };
  }

  saveIp(record: IpRecord): void {
    this.run(
      `INSERT INTO ip_failures (ip, failed_attempts, locked_until) VALUES (?, ?, ?)
       ON CONFLICT(ip) DO UPDATE SET failed_attempts = excluded.failed_attempts, locked_until = excluded.locked_until`,
      [record.ip, record.failedAttempts, record.lockedUntil],
    );
  }

  resetIp(ip: string): void {
    this.run('DELETE FROM ip_failures WHERE ip = ?', [ip]);
  }

  insertRefresh(input: {
    id: string;
    userId: string;
    tokenHash: string;
    familyId: string;
    scope: string | null;
    clientId: string | null;
    expiresAt: number;
    createdAt: number;
  }): void {
    this.run(
      `INSERT INTO refresh_tokens (
        id, user_id, token_hash, family_id, scope, client_id, expires_at, revoked_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      [
        input.id,
        input.userId,
        input.tokenHash,
        input.familyId,
        input.scope,
        input.clientId,
        input.expiresAt,
        input.createdAt,
      ],
    );
  }

  findRefreshByHash(tokenHash: string): RefreshRecord | null {
    const row = this.one<{
      id: string;
      user_id: string;
      token_hash: string;
      family_id: string;
      scope: string | null;
      client_id: string | null;
      expires_at: number;
      revoked_at: number | null;
      created_at: number;
    }>('SELECT * FROM refresh_tokens WHERE token_hash = ?', [tokenHash]);
    if (!row) return null;
    return {
      id: row.id,
      userId: row.user_id,
      tokenHash: row.token_hash,
      familyId: row.family_id,
      scope: row.scope,
      clientId: row.client_id,
      expiresAt: row.expires_at,
      revokedAt: row.revoked_at,
      createdAt: row.created_at,
    };
  }

  revokeRefresh(id: string, at: number): void {
    this.run('UPDATE refresh_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL', [at, id]);
  }

  revokeRefreshFamily(familyId: string, at: number): void {
    this.run('UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL', [at, familyId]);
  }

  revokeAllRefreshForUser(userId: string, at: number): void {
    this.run('UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL', [at, userId]);
  }

  revokeAccess(jti: string, expiresAt: number): void {
    this.run('INSERT OR IGNORE INTO revoked_access (jti, expires_at) VALUES (?, ?)', [jti, expiresAt]);
  }

  isAccessRevoked(jti: string): boolean {
    const row = this.one<{ jti: string }>('SELECT jti FROM revoked_access WHERE jti = ?', [jti]);
    return row !== null;
  }

  purgeExpiredAccess(now: number): void {
    this.run('DELETE FROM revoked_access WHERE expires_at <= ?', [now]);
  }

  insertOrder(input: OrderRecord): void {
    this.run(
      'INSERT INTO orders (id, user_id, sku, quantity, status, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      [input.id, input.userId, input.sku, input.quantity, input.status, input.createdAt],
    );
  }

  listOrders(userId: string, limit: number): OrderRecord[] {
    const rows = this.many<OrderRow>(
      'SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC LIMIT ?',
      [userId, limit],
    );
    return rows.map(mapOrder);
  }

  findOrder(userId: string, id: string): OrderRecord | null {
    const row = this.one<OrderRow>('SELECT * FROM orders WHERE id = ? AND user_id = ?', [id, userId]);
    return row ? mapOrder(row) : null;
  }

  updateOrderStatus(userId: string, id: string, status: OrderRecord['status']): boolean {
    const before = this.findOrder(userId, id);
    if (!before) return false;
    this.run('UPDATE orders SET status = ? WHERE id = ? AND user_id = ?', [status, id, userId]);
    return true;
  }

  deleteOrder(userId: string, id: string): boolean {
    const before = this.findOrder(userId, id);
    if (!before) return false;
    this.run('DELETE FROM orders WHERE id = ? AND user_id = ?', [id, userId]);
    return true;
  }

  insertClient(input: {
    id: string;
    name: string;
    secretHash: string;
    redirectUris: string[];
    allowedScopes: string[];
    defaultScope: string;
    createdAt: number;
  }): void {
    this.run(
      `INSERT INTO oauth_clients (id, name, secret_hash, redirect_uris, allowed_scopes, default_scope, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        input.id,
        input.name,
        input.secretHash,
        JSON.stringify(input.redirectUris),
        JSON.stringify(input.allowedScopes),
        input.defaultScope,
        input.createdAt,
      ],
    );
  }

  findClient(id: string): OauthClientRecord | null {
    const row = this.one<{
      id: string;
      name: string;
      secret_hash: string;
      redirect_uris: string;
      allowed_scopes: string;
      default_scope: string;
      created_at: number;
    }>('SELECT * FROM oauth_clients WHERE id = ?', [id]);
    if (!row) return null;
    return {
      id: row.id,
      name: row.name,
      secretHash: row.secret_hash,
      redirectUris: JSON.parse(row.redirect_uris) as string[],
      allowedScopes: JSON.parse(row.allowed_scopes) as string[],
      defaultScope: row.default_scope,
      createdAt: row.created_at,
    };
  }

  insertCode(input: OauthCodeRecord): void {
    this.run(
      `INSERT INTO oauth_codes (
        code_hash, client_id, user_id, redirect_uri, scope, state, code_challenge, expires_at, used_at, refresh_family_id
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
      [
        input.codeHash,
        input.clientId,
        input.userId,
        input.redirectUri,
        input.scope,
        input.state,
        input.codeChallenge,
        input.expiresAt,
      ],
    );
  }

  findCode(codeHash: string): OauthCodeRecord | null {
    const row = this.one<{
      code_hash: string;
      client_id: string;
      user_id: string;
      redirect_uri: string;
      scope: string;
      state: string;
      code_challenge: string;
      expires_at: number;
      used_at: number | null;
      refresh_family_id: string | null;
    }>('SELECT * FROM oauth_codes WHERE code_hash = ?', [codeHash]);
    if (!row) return null;
    return {
      codeHash: row.code_hash,
      clientId: row.client_id,
      userId: row.user_id,
      redirectUri: row.redirect_uri,
      scope: row.scope,
      state: row.state,
      codeChallenge: row.code_challenge,
      expiresAt: row.expires_at,
      usedAt: row.used_at,
      refreshFamilyId: row.refresh_family_id,
    };
  }

  markCodeUsed(codeHash: string, usedAt: number, refreshFamilyId: string): void {
    this.run('UPDATE oauth_codes SET used_at = ?, refresh_family_id = ? WHERE code_hash = ?', [
      usedAt,
      refreshFamilyId,
      codeHash,
    ]);
  }

  insertAudit(input: AuditRecord): void {
    this.run('INSERT INTO audit_events (id, at, type, actor_id, ip, detail) VALUES (?, ?, ?, ?, ?, ?)', [
      input.id,
      input.at,
      input.type,
      input.actorId,
      input.ip,
      input.detail,
    ]);
  }

  listAudit(limit: number): AuditRecord[] {
    const rows = this.many<{
      id: string;
      at: number;
      type: string;
      actor_id: string | null;
      ip: string | null;
      detail: string;
    }>('SELECT * FROM audit_events ORDER BY at DESC LIMIT ?', [limit]);
    return rows.map((row) => ({
      id: row.id,
      at: row.at,
      type: row.type,
      actorId: row.actor_id,
      ip: row.ip,
      detail: row.detail,
    }));
  }

  insertUpload(input: UploadRecord): void {
    this.run(
      `INSERT INTO uploads (id, user_id, filename, content_type, size_bytes, status, cdn_url, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        input.id,
        input.userId,
        input.filename,
        input.contentType,
        input.sizeBytes,
        input.status,
        input.cdnUrl,
        input.createdAt,
      ],
    );
  }

  findUpload(userId: string, id: string): UploadRecord | null {
    const row = this.one<UploadRow>('SELECT * FROM uploads WHERE id = ? AND user_id = ?', [id, userId]);
    return row ? mapUpload(row) : null;
  }

  markUpload(id: string, status: UploadRecord['status'], cdnUrl: string | null): void {
    this.run('UPDATE uploads SET status = ?, cdn_url = ? WHERE id = ?', [status, cdnUrl, id]);
  }

  private migrate(): void {
    this.raw.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email_hmac TEXT NOT NULL UNIQUE,
        email_enc TEXT NOT NULL,
        name_enc TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        locked_until INTEGER,
        created_at INTEGER NOT NULL
      ) STRICT;

      CREATE TABLE IF NOT EXISTS ip_failures (
        ip TEXT PRIMARY KEY,
        failed_attempts INTEGER NOT NULL,
        locked_until INTEGER
      ) STRICT;

      CREATE TABLE IF NOT EXISTS refresh_tokens (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id),
        token_hash TEXT NOT NULL UNIQUE,
        family_id TEXT NOT NULL,
        scope TEXT,
        client_id TEXT,
        expires_at INTEGER NOT NULL,
        revoked_at INTEGER,
        created_at INTEGER NOT NULL
      ) STRICT;

      CREATE TABLE IF NOT EXISTS revoked_access (
        jti TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      ) STRICT;

      CREATE TABLE IF NOT EXISTS orders (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id),
        sku TEXT NOT NULL,
        quantity INTEGER NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('created', 'paid', 'cancelled')),
        created_at INTEGER NOT NULL
      ) STRICT;

      CREATE TABLE IF NOT EXISTS oauth_clients (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        secret_hash TEXT NOT NULL,
        redirect_uris TEXT NOT NULL,
        allowed_scopes TEXT NOT NULL,
        default_scope TEXT NOT NULL,
        created_at INTEGER NOT NULL
      ) STRICT;

      CREATE TABLE IF NOT EXISTS oauth_codes (
        code_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL REFERENCES oauth_clients(id),
        user_id TEXT NOT NULL REFERENCES users(id),
        redirect_uri TEXT NOT NULL,
        scope TEXT NOT NULL,
        state TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER,
        refresh_family_id TEXT
      ) STRICT;

      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        at INTEGER NOT NULL,
        type TEXT NOT NULL,
        actor_id TEXT REFERENCES users(id),
        ip TEXT,
        detail TEXT NOT NULL
      ) STRICT;

      CREATE TABLE IF NOT EXISTS uploads (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id),
        filename TEXT NOT NULL,
        content_type TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('accepted', 'stored', 'rejected')),
        cdn_url TEXT,
        created_at INTEGER NOT NULL
      ) STRICT;
    `);
  }

  private one<T>(sql: string, params: SqlValue[] = []): T | null {
    const row = this.raw.prepare(sql).get(...params) as T | undefined;
    return row ?? null;
  }

  private many<T>(sql: string, params: SqlValue[] = []): T[] {
    return this.raw.prepare(sql).all(...params) as T[];
  }

  private run(sql: string, params: SqlValue[] = []): void {
    this.raw.prepare(sql).run(...params);
  }
}

type OrderRow = {
  id: string;
  user_id: string;
  sku: string;
  quantity: number;
  status: OrderRecord['status'];
  created_at: number;
};

type UploadRow = {
  id: string;
  user_id: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  status: UploadRecord['status'];
  cdn_url: string | null;
  created_at: number;
};

function mapUser(row: UserRow): UserRecord {
  return {
    id: row.id,
    emailHmac: row.email_hmac,
    emailEnc: row.email_enc,
    nameEnc: row.name_enc,
    passwordHash: row.password_hash,
    role: row.role,
    failedAttempts: row.failed_attempts,
    lockedUntil: row.locked_until,
    createdAt: row.created_at,
  };
}

function mapOrder(row: OrderRow): OrderRecord {
  return {
    id: row.id,
    userId: row.user_id,
    sku: row.sku,
    quantity: row.quantity,
    status: row.status,
    createdAt: row.created_at,
  };
}

function mapUpload(row: UploadRow): UploadRecord {
  return {
    id: row.id,
    userId: row.user_id,
    filename: row.filename,
    contentType: row.content_type,
    sizeBytes: row.size_bytes,
    status: row.status,
    cdnUrl: row.cdn_url,
    createdAt: row.created_at,
  };
}

export function isUniqueConstraint(error: unknown): boolean {
  return error instanceof Error && /UNIQUE constraint failed/i.test(error.message);
}
