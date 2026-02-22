import { db } from '../database';
import { PasswordService } from '../utils/password';
import { logger } from '../utils/logger';

export interface User {
  id: string;
  email: string;
  password_hash: string;
  first_name?: string;
  last_name?: string;
  is_active: boolean;
  is_verified: boolean;
  failed_login_attempts: number;
  locked_until?: Date;
  created_at: Date;
  updated_at: Date;
}

export interface CreateUserDTO {
  email: string;
  password: string;
  first_name?: string;
  last_name?: string;
}

export class UserModel {
  public static async create(data: CreateUserDTO): Promise<User> {
    const passwordHash = await PasswordService.hash(data.password);
    const id = require('uuid').v4();

    const query = `
      INSERT INTO users (id, email, password_hash, first_name, last_name)
      VALUES (?, ?, ?, ?, ?)
    `;

    const values = [id, data.email, passwordHash, data.first_name, data.last_name];

    try {
      await db.query(query, values);
      const user = await this.findById(id);
      logger.info('User created', { userId: id, email: data.email });
      return user!;
    } catch (error: any) {
      if (error.code === 'ER_DUP_ENTRY' || error.errno === 1062) {
        throw new Error('Email already exists');
      }
      logger.error('Error creating user:', error);
      throw new Error('Failed to create user');
    }
  }

  public static async findById(id: string): Promise<User | null> {
    const query = 'SELECT * FROM users WHERE id = ?';
    const result = await db.query<User>(query, [id]);
    return result.rows[0] || null;
  }

  public static async findByEmail(email: string): Promise<User | null> {
    const query = 'SELECT * FROM users WHERE email = ?';
    const result = await db.query<User>(query, [email]);
    return result.rows[0] || null;
  }

  public static async updateLastLogin(userId: string): Promise<void> {
    const query = `
      UPDATE users 
      SET failed_login_attempts = 0, locked_until = NULL
      WHERE id = ?
    `;
    await db.query(query, [userId]);
  }

  public static async incrementFailedAttempts(userId: string): Promise<void> {
    const query = `
      UPDATE users 
      SET failed_login_attempts = failed_login_attempts + 1,
          locked_until = CASE 
            WHEN failed_login_attempts + 1 >= 5 THEN DATE_ADD(NOW(), INTERVAL 15 MINUTE)
            ELSE NULL
          END
      WHERE id = ?
    `;
    await db.query(query, [userId]);
  }

  public static async isLocked(user: User): Promise<boolean> {
    if (!user.locked_until) return false;
    
    const lockedUntil = new Date(user.locked_until);
    const now = new Date();
    
    return lockedUntil > now;
  }

  public static async updatePassword(userId: string, newPassword: string): Promise<void> {
    const passwordHash = await PasswordService.hash(newPassword);
    const query = `
      UPDATE users 
      SET password_hash = ?
      WHERE id = ?
    `;
    await db.query(query, [passwordHash, userId]);
    logger.info('Password updated', { userId });
  }

  public static async deactivate(userId: string): Promise<void> {
    const query = `
      UPDATE users 
      SET is_active = false
      WHERE id = ?
    `;
    await db.query(query, [userId]);
    logger.info('User deactivated', { userId });
  }
}
