import { db } from '../database';
import { logger } from '../utils/logger';

export interface AuditLog {
  id: string;
  user_id?: string;
  action: string;
  ip_address?: string;
  user_agent?: string;
  metadata?: any;
  success: boolean;
  created_at: Date;
}

export interface CreateAuditLogDTO {
  userId?: string;
  action: string;
  ipAddress?: string;
  userAgent?: string;
  metadata?: any;
  success: boolean;
}

export class AuditLogModel {
  public static async create(data: CreateAuditLogDTO): Promise<void> {
    const id = require('uuid').v4();
    const query = `
      INSERT INTO audit_logs (id, user_id, action, ip_address, user_agent, metadata, success)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `;

    const values = [
      id,
      data.userId || null,
      data.action,
      data.ipAddress,
      data.userAgent,
      JSON.stringify(data.metadata || {}),
      data.success,
    ];

    try {
      await db.query(query, values);
      logger.debug('Audit log created', { action: data.action });
    } catch (error) {
      logger.error('Failed to create audit log:', error);
    }
  }

  public static async findByUserId(userId: string, limit: number = 50): Promise<AuditLog[]> {
    const query = `
      SELECT * FROM audit_logs 
      WHERE user_id = ? 
      ORDER BY created_at DESC 
      LIMIT ?
    `;
    const result = await db.query<AuditLog>(query, [userId, limit]);
    return result.rows;
  }

  public static async findByAction(action: string, limit: number = 100): Promise<AuditLog[]> {
    const query = `
      SELECT * FROM audit_logs 
      WHERE action = ? 
      ORDER BY created_at DESC 
      LIMIT ?
    `;
    const result = await db.query<AuditLog>(query, [action, limit]);
    return result.rows;
  }
}
