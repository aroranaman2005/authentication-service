import mysql from 'mysql2/promise';
import { config } from '../config';
import { logger } from '../utils/logger';

class Database {
  private pool: mysql.Pool;
  private static instance: Database;

  private constructor() {
    this.pool = mysql.createPool({
      host: config.database.host,
      port: config.database.port,
      database: config.database.name,
      user: config.database.user,
      password: config.database.password,
      ssl: config.database.ssl ? { rejectUnauthorized: false } : undefined,
      connectionLimit: config.database.poolMax,
      queueLimit: 0,
      waitForConnections: true,
      enableKeepAlive: true,
      keepAliveInitialDelay: 0,
    });

    this.pool.on('connection', () => {
      logger.debug('New database connection established');
    });
  }

  public static getInstance(): Database {
    if (!Database.instance) {
      Database.instance = new Database();
    }
    return Database.instance;
  }

  public async query<T = any>(text: string, params?: any[]): Promise<{ rows: T[]; rowCount: number }> {
    const start = Date.now();
    try {
      const [rows] = await this.pool.query(text, params);
      const duration = Date.now() - start;
      const rowCount = Array.isArray(rows) ? rows.length : 0;
      logger.debug('Executed query', { text, duration, rows: rowCount });
      return { rows: rows as T[], rowCount };
    } catch (error) {
      logger.error('Query error:', { text, error });
      throw error;
    }
  }

  public async getClient(): Promise<mysql.PoolConnection> {
    return await this.pool.getConnection();
  }

  public async transaction<T>(
    callback: (client: mysql.PoolConnection) => Promise<T>
  ): Promise<T> {
    const client = await this.getClient();
    try {
      await client.beginTransaction();
      const result = await callback(client);
      await client.commit();
      return result;
    } catch (error) {
      await client.rollback();
      throw error;
    } finally {
      client.release();
    }
  }

  public async healthCheck(): Promise<boolean> {
    try {
      await this.pool.query('SELECT 1');
      return true;
    } catch (error) {
      logger.error('Database health check failed:', error);
      return false;
    }
  }

  public async close(): Promise<void> {
    await this.pool.end();
    logger.info('Database connection pool closed');
  }
}

export const db = Database.getInstance();
