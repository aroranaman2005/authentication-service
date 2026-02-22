import { db } from '../database';
import { logger } from '../utils/logger';

export interface RefreshToken {
  id: string;
  session_id: string;
  token_hash: string;
  is_revoked: boolean;
  expires_at: Date;
  created_at: Date;
  revoked_at?: Date;
  replaced_by?: string;
}

export interface CreateRefreshTokenDTO {
  sessionId: string;
  tokenHash: string;
  expiresAt: Date;
}

export class RefreshTokenModel {
  public static async create(data: CreateRefreshTokenDTO): Promise<RefreshToken> {
    const id = require('uuid').v4();
    const query = `
      INSERT INTO refresh_tokens (id, session_id, token_hash, expires_at)
      VALUES (?, ?, ?, ?)
    `;

    const values = [id, data.sessionId, data.tokenHash, data.expiresAt];

    await db.query(query, values);
    const token = await this.findByTokenHash(data.tokenHash);
    logger.debug('Refresh token created', { tokenId: id });
    return token!;
  }

  public static async findByTokenHash(tokenHash: string): Promise<RefreshToken | null> {
    const query = `
      SELECT * FROM refresh_tokens 
      WHERE token_hash = ?
    `;
    const result = await db.query<RefreshToken>(query, [tokenHash]);
    return result.rows[0] || null;
  }

  public static async revoke(tokenId: string, replacedBy?: string): Promise<void> {
    const query = `
      UPDATE refresh_tokens 
      SET is_revoked = true, 
          revoked_at = CURRENT_TIMESTAMP,
          replaced_by = ?
      WHERE id = ?
    `;
    await db.query(query, [replacedBy || null, tokenId]);
    logger.debug('Refresh token revoked', { tokenId });
  }

  public static async revokeBySessionId(sessionId: string): Promise<void> {
    const query = `
      UPDATE refresh_tokens 
      SET is_revoked = true, revoked_at = CURRENT_TIMESTAMP
      WHERE session_id = ? AND is_revoked = false
    `;
    const result = await db.query(query, [sessionId]);
    logger.debug('Session tokens revoked', { sessionId, count: result.rowCount });
  }

  public static async isValid(token: RefreshToken): Promise<boolean> {
    if (token.is_revoked) {
      return false;
    }

    const now = new Date();
    const expiresAt = new Date(token.expires_at);

    return expiresAt > now;
  }

  public static async cleanupExpiredTokens(): Promise<void> {
    const query = `
      DELETE FROM refresh_tokens 
      WHERE expires_at < DATE_SUB(NOW(), INTERVAL 7 DAY)
    `;
    const result = await db.query(query);
    logger.info('Expired refresh tokens cleaned up', { count: result.rowCount });
  }
}
