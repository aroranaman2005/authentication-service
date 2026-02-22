import { db } from '../database';
import { config } from '../config';
import { logger } from '../utils/logger';

export interface Session {
  id: string;
  user_id: string;
  refresh_token_hash: string;
  device_info?: any;
  ip_address?: string;
  user_agent?: string;
  is_active: boolean;
  last_activity: Date;
  expires_at: Date;
  created_at: Date;
}

export interface CreateSessionDTO {
  userId: string;
  refreshTokenHash: string;
  deviceInfo?: any;
  ipAddress?: string;
  userAgent?: string;
}

export class SessionModel {
  public static async create(data: CreateSessionDTO): Promise<Session> {
    const id = require('uuid').v4();
    const expiresAt = new Date();
    const days = parseInt(config.session.inactivityTimeout.replace('d', ''));
    expiresAt.setDate(expiresAt.getDate() + days);

    const query = `
      INSERT INTO sessions (id, user_id, refresh_token_hash, device_info, ip_address, user_agent, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `;

    const values = [
      id,
      data.userId,
      data.refreshTokenHash,
      JSON.stringify(data.deviceInfo || {}),
      data.ipAddress,
      data.userAgent,
      expiresAt,
    ];

    await db.query(query, values);
    const session = await this.findById(id);
    logger.info('Session created', { sessionId: id, userId: data.userId });
    return session!;
  }

  public static async findById(sessionId: string): Promise<Session | null> {
    const query = 'SELECT * FROM sessions WHERE id = ?';
    const result = await db.query<Session>(query, [sessionId]);
    return result.rows[0] || null;
  }

  public static async findByUserId(userId: string): Promise<Session[]> {
    const query = `
      SELECT * FROM sessions 
      WHERE user_id = ? AND is_active = true
      ORDER BY last_activity DESC
    `;
    const result = await db.query<Session>(query, [userId]);
    return result.rows;
  }

  public static async updateActivity(sessionId: string): Promise<void> {
    const query = `
      UPDATE sessions 
      SET last_activity = CURRENT_TIMESTAMP
      WHERE id = ?
    `;
    await db.query(query, [sessionId]);
  }

  public static async revoke(sessionId: string): Promise<void> {
    const query = `
      UPDATE sessions 
      SET is_active = false
      WHERE id = ?
    `;
    await db.query(query, [sessionId]);
    logger.info('Session revoked', { sessionId });
  }

  public static async revokeAllUserSessions(userId: string, exceptSessionId?: string): Promise<void> {
    let query = `
      UPDATE sessions 
      SET is_active = false
      WHERE user_id = ?
    `;
    const params: any[] = [userId];

    if (exceptSessionId) {
      query += ' AND id != ?';
      params.push(exceptSessionId);
    }

    const result = await db.query(query, params);
    logger.info('User sessions revoked', { userId, count: result.rowCount });
  }

  public static async enforceMaxSessions(userId: string): Promise<void> {
    const sessions = await this.findByUserId(userId);
    
    if (sessions.length > config.session.maxSessionsPerUser) {
      const sessionsToRevoke = sessions
        .sort((a, b) => new Date(a.last_activity).getTime() - new Date(b.last_activity).getTime())
        .slice(0, sessions.length - config.session.maxSessionsPerUser);

      for (const session of sessionsToRevoke) {
        await this.revoke(session.id);
      }

      logger.info('Enforced max sessions', { 
        userId, 
        revokedCount: sessionsToRevoke.length 
      });
    }
  }

  public static async cleanupExpiredSessions(): Promise<void> {
    const query = `
      UPDATE sessions 
      SET is_active = false 
      WHERE expires_at < CURRENT_TIMESTAMP AND is_active = true
    `;
    const result = await db.query(query);
    logger.info('Expired sessions cleaned up', { count: result.rowCount });
  }

}
