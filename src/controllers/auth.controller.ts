import { Response } from 'express';
import { v4 as uuidv4 } from 'uuid';
import { UserModel } from '../models/user.model';
import { SessionModel } from '../models/session.model';
import { RefreshTokenModel } from '../models/refreshToken.model';
import { AuditLogModel } from '../models/auditLog.model';
import { TokenService } from '../utils/token';
import { PasswordService } from '../utils/password';
import { logger } from '../utils/logger';
import { AuthRequest } from '../middleware/auth.middleware';

export class AuthController {
  public static async register(req: AuthRequest, res: Response): Promise<void> {
    const { email, password, first_name, last_name } = req.body;

    try {
      // Validate password strength
      const passwordValidation = PasswordService.validate(password);
      if (!passwordValidation.valid) {
        res.status(400).json({
          error: 'Password does not meet requirements',
          details: passwordValidation.errors,
        });
        return;
      }

      // Create user
      const user = await UserModel.create({
        email,
        password,
        first_name,
        last_name,
      });

      // Log the registration
      await AuditLogModel.create({
        userId: user.id,
        action: 'USER_REGISTERED',
        ipAddress: req.ip,
        userAgent: req.get('user-agent'),
        success: true,
      });

      logger.info('User registered successfully', { userId: user.id, email });

      res.status(201).json({
        message: 'User registered successfully',
        user: {
          id: user.id,
          email: user.email,
          first_name: user.first_name,
          last_name: user.last_name,
        },
      });
    } catch (error: any) {
      logger.error('Registration error:', error);

      await AuditLogModel.create({
        action: 'USER_REGISTRATION_FAILED',
        ipAddress: req.ip,
        userAgent: req.get('user-agent'),
        metadata: { email, error: error.message },
        success: false,
      });

      if (error.message === 'Email already exists') {
        res.status(409).json({ error: error.message });
        return;
      }

      throw error;
    }
  }

  public static async login(req: AuthRequest, res: Response): Promise<void> {
    const { email, password } = req.body;

    try {
      // Find user
      const user = await UserModel.findByEmail(email);

      if (!user) {
        await AuditLogModel.create({
          action: 'LOGIN_FAILED',
          ipAddress: req.ip,
          userAgent: req.get('user-agent'),
          metadata: { email, reason: 'User not found' },
          success: false,
        });

        res.status(401).json({ error: 'Invalid credentials' });
        return;
      }

      // Check if account is locked
      if (await UserModel.isLocked(user)) {
        await AuditLogModel.create({
          userId: user.id,
          action: 'LOGIN_FAILED',
          ipAddress: req.ip,
          userAgent: req.get('user-agent'),
          metadata: { reason: 'Account locked' },
          success: false,
        });

        res.status(403).json({ 
          error: 'Account is locked due to multiple failed login attempts',
          locked_until: user.locked_until,
        });
        return;
      }

      // Verify password
      const isValidPassword = await PasswordService.compare(password, user.password_hash);

      if (!isValidPassword) {
        await UserModel.incrementFailedAttempts(user.id);

        await AuditLogModel.create({
          userId: user.id,
          action: 'LOGIN_FAILED',
          ipAddress: req.ip,
          userAgent: req.get('user-agent'),
          metadata: { reason: 'Invalid password' },
          success: false,
        });

        res.status(401).json({ error: 'Invalid credentials' });
        return;
      }

      // Check if user is active
      if (!user.is_active) {
        res.status(403).json({ error: 'Account is deactivated' });
        return;
      }

      // Generate tokens
      const sessionId = uuidv4();
      const tokenId = uuidv4();

      const accessToken = TokenService.generateAccessToken({
        userId: user.id,
        email: user.email,
        sessionId,
      });

      const refreshToken = TokenService.generateRefreshToken({
        userId: user.id,
        sessionId,
        tokenId,
      });

      const refreshTokenHash = PasswordService.hashToken(refreshToken);

      // Create session
      const session = await SessionModel.create({
        userId: user.id,
        refreshTokenHash,
        deviceInfo: {
          userAgent: req.get('user-agent'),
          platform: req.get('sec-ch-ua-platform'),
        },
        ipAddress: req.ip,
        userAgent: req.get('user-agent'),
      });

      // Create refresh token record
      const expiresAt = new Date();
      expiresAt.setDate(expiresAt.getDate() + 7); // 7 days
      
      await RefreshTokenModel.create({
        sessionId: session.id,
        tokenHash: refreshTokenHash,
        expiresAt,
      });

      // Update user login info
      await UserModel.updateLastLogin(user.id);

      // Enforce max sessions per user
      await SessionModel.enforceMaxSessions(user.id);

      // Log successful login
      await AuditLogModel.create({
        userId: user.id,
        action: 'LOGIN_SUCCESS',
        ipAddress: req.ip,
        userAgent: req.get('user-agent'),
        metadata: { sessionId: session.id },
        success: true,
      });

      logger.info('User logged in', { userId: user.id, sessionId: session.id });

      res.status(200).json({
        message: 'Login successful',
        accessToken,
        refreshToken,
        user: {
          id: user.id,
          email: user.email,
          first_name: user.first_name,
          last_name: user.last_name,
        },
      });
    } catch (error) {
      logger.error('Login error:', error);
      throw error;
    }
  }

  public static async refreshToken(req: AuthRequest, res: Response): Promise<void> {
    const { refreshToken } = req.body;

    try {
      if (!refreshToken) {
        res.status(400).json({ error: 'Refresh token is required' });
        return;
      }

      // Verify refresh token
      const payload = TokenService.verifyRefreshToken(refreshToken);
      const tokenHash = PasswordService.hashToken(refreshToken);

      // Find refresh token in database
      const storedToken = await RefreshTokenModel.findByTokenHash(tokenHash);

      if (!storedToken) {
        res.status(401).json({ error: 'Invalid refresh token' });
        return;
      }

      // Check if token is valid
      if (!(await RefreshTokenModel.isValid(storedToken))) {
        res.status(401).json({ error: 'Refresh token is expired or revoked' });
        return;
      }

      // Find session
      const session = await SessionModel.findById(payload.sessionId);

      if (!session || !session.is_active) {
        res.status(401).json({ error: 'Session is no longer active' });
        return;
      }

      // Find user
      const user = await UserModel.findById(payload.userId);

      if (!user || !user.is_active) {
        res.status(401).json({ error: 'User is not active' });
        return;
      }

      // Generate new tokens (token rotation)
      const newTokenId = uuidv4();

      const newAccessToken = TokenService.generateAccessToken({
        userId: user.id,
        email: user.email,
        sessionId: session.id,
      });

      const newRefreshToken = TokenService.generateRefreshToken({
        userId: user.id,
        sessionId: session.id,
        tokenId: newTokenId,
      });

      const newRefreshTokenHash = PasswordService.hashToken(newRefreshToken);

      // Create new refresh token record
      const expiresAt = new Date();
      expiresAt.setDate(expiresAt.getDate() + 7);

      const newTokenRecord = await RefreshTokenModel.create({
        sessionId: session.id,
        tokenHash: newRefreshTokenHash,
        expiresAt,
      });

      // Revoke old refresh token
      await RefreshTokenModel.revoke(storedToken.id, newTokenRecord.id);

      // Update session activity
      await SessionModel.updateActivity(session.id);

      logger.info('Token refreshed', { userId: user.id, sessionId: session.id });

      res.status(200).json({
        message: 'Token refreshed successfully',
        accessToken: newAccessToken,
        refreshToken: newRefreshToken,
      });
    } catch (error: any) {
      logger.error('Token refresh error:', error);
      
      if (error.message === 'Refresh token expired') {
        res.status(401).json({ error: 'Refresh token expired', code: 'TOKEN_EXPIRED' });
        return;
      }
      
      throw error;
    }
  }

  public static async logout(req: AuthRequest, res: Response): Promise<void> {
    try {
      const sessionId = req.user?.sessionId;

      if (!sessionId) {
        res.status(400).json({ error: 'No active session' });
        return;
      }

      // Revoke session
      await SessionModel.revoke(sessionId);

      // Revoke all refresh tokens for this session
      await RefreshTokenModel.revokeBySessionId(sessionId);

      // Log logout
      await AuditLogModel.create({
        userId: req.user?.userId,
        action: 'LOGOUT',
        ipAddress: req.ip,
        userAgent: req.get('user-agent'),
        metadata: { sessionId },
        success: true,
      });

      logger.info('User logged out', { userId: req.user?.userId, sessionId });

      res.status(200).json({ message: 'Logged out successfully' });
    } catch (error) {
      logger.error('Logout error:', error);
      throw error;
    }
  }

  public static async logoutAllDevices(req: AuthRequest, res: Response): Promise<void> {
    try {
      const userId = req.user?.userId;
      const currentSessionId = req.user?.sessionId;

      if (!userId) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }

      // Revoke all sessions except current one
      await SessionModel.revokeAllUserSessions(userId, currentSessionId);

      // Log action
      await AuditLogModel.create({
        userId,
        action: 'LOGOUT_ALL_DEVICES',
        ipAddress: req.ip,
        userAgent: req.get('user-agent'),
        metadata: { exceptSessionId: currentSessionId },
        success: true,
      });

      logger.info('User logged out from all devices', { userId });

      res.status(200).json({ message: 'Logged out from all devices successfully' });
    } catch (error) {
      logger.error('Logout all devices error:', error);
      throw error;
    }
  }

  public static async getSessions(req: AuthRequest, res: Response): Promise<void> {
    try {
      const userId = req.user?.userId;

      if (!userId) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }

      const sessions = await SessionModel.findByUserId(userId);

      const formattedSessions = sessions.map(session => ({
        id: session.id,
        deviceInfo: session.device_info,
        ipAddress: session.ip_address,
        lastActivity: session.last_activity,
        createdAt: session.created_at,
        isCurrent: session.id === req.user?.sessionId,
      }));

      res.status(200).json({ sessions: formattedSessions });
    } catch (error) {
      logger.error('Get sessions error:', error);
      throw error;
    }
  }

  public static async revokeSession(req: AuthRequest, res: Response): Promise<void> {
    try {
      const userId = req.user?.userId;
      const { sessionId } = req.params;

      if (!userId) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }

      // Find session
      const session = await SessionModel.findById(sessionId);

      if (!session) {
        res.status(404).json({ error: 'Session not found' });
        return;
      }

      // Verify session belongs to user
      if (session.user_id !== userId) {
        res.status(403).json({ error: 'Forbidden' });
        return;
      }

      // Revoke session
      await SessionModel.revoke(sessionId);

      // Log action
      await AuditLogModel.create({
        userId,
        action: 'SESSION_REVOKED',
        ipAddress: req.ip,
        userAgent: req.get('user-agent'),
        metadata: { revokedSessionId: sessionId },
        success: true,
      });

      logger.info('Session revoked', { userId, sessionId });

      res.status(200).json({ message: 'Session revoked successfully' });
    } catch (error) {
      logger.error('Revoke session error:', error);
      throw error;
    }
  }

  public static async changePassword(req: AuthRequest, res: Response): Promise<void> {
    const { currentPassword, newPassword } = req.body;

    try {
      const userId = req.user?.userId;

      if (!userId) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }

      // Find user
      const user = await UserModel.findById(userId);

      if (!user) {
        res.status(404).json({ error: 'User not found' });
        return;
      }

      // Verify current password
      const isValidPassword = await PasswordService.compare(currentPassword, user.password_hash);

      if (!isValidPassword) {
        res.status(401).json({ error: 'Current password is incorrect' });
        return;
      }

      // Validate new password
      const passwordValidation = PasswordService.validate(newPassword);
      if (!passwordValidation.valid) {
        res.status(400).json({
          error: 'New password does not meet requirements',
          details: passwordValidation.errors,
        });
        return;
      }

      // Update password
      await UserModel.updatePassword(userId, newPassword);

      // Revoke all sessions except current
      await SessionModel.revokeAllUserSessions(userId, req.user?.sessionId);

      // Log action
      await AuditLogModel.create({
        userId,
        action: 'PASSWORD_CHANGED',
        ipAddress: req.ip,
        userAgent: req.get('user-agent'),
        success: true,
      });

      logger.info('Password changed', { userId });

      res.status(200).json({ message: 'Password changed successfully' });
    } catch (error) {
      logger.error('Change password error:', error);
      throw error;
    }
  }

  public static async getProfile(req: AuthRequest, res: Response): Promise<void> {
    try {
      const userId = req.user?.userId;

      if (!userId) {
        res.status(401).json({ error: 'Unauthorized' });
        return;
      }

      const user = await UserModel.findById(userId);

      if (!user) {
        res.status(404).json({ error: 'User not found' });
        return;
      }

      res.status(200).json({
        user: {
          id: user.id,
          email: user.email,
          first_name: user.first_name,
          last_name: user.last_name,
          is_verified: user.is_verified,
          created_at: user.created_at,
        },
      });
    } catch (error) {
      logger.error('Get profile error:', error);
      throw error;
    }
  }
}
