import { Request, Response, NextFunction } from 'express';
import { TokenService } from '../utils/token';
import { SessionModel } from '../models/session.model';
import { UserModel } from '../models/user.model';
import { logger } from '../utils/logger';

export interface AuthRequest extends Request {
  user?: {
    userId: string;
    email: string;
    sessionId: string;
  };
}

export const authenticate = async (
  req: AuthRequest,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'No token provided' });
      return;
    }

    const token = authHeader.substring(7);

    // Verify access token
    const payload = TokenService.verifyAccessToken(token);

    // Verify session is still active
    const session = await SessionModel.findById(payload.sessionId);
    
    if (!session || !session.is_active) {
      res.status(401).json({ error: 'Session is no longer active' });
      return;
    }

    // Verify user is still active
    const user = await UserModel.findById(payload.userId);
    
    if (!user || !user.is_active) {
      res.status(401).json({ error: 'User is not active' });
      return;
    }

    // Update session activity
    await SessionModel.updateActivity(payload.sessionId);

    // Attach user info to request
    req.user = {
      userId: payload.userId,
      email: payload.email,
      sessionId: payload.sessionId,
    };

    next();
  } catch (error: any) {
    logger.error('Authentication error:', error);
    
    if (error.message === 'Access token expired') {
      res.status(401).json({ error: 'Token expired', code: 'TOKEN_EXPIRED' });
      return;
    }
    
    res.status(401).json({ error: 'Invalid token' });
  }
};

export const optionalAuthenticate = async (
  req: AuthRequest,
  _res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      next();
      return;
    }

    const token = authHeader.substring(7);
    const payload = TokenService.verifyAccessToken(token);

    const session = await SessionModel.findById(payload.sessionId);
    if (session && session.is_active) {
      const user = await UserModel.findById(payload.userId);
      if (user && user.is_active) {
        req.user = {
          userId: payload.userId,
          email: payload.email,
          sessionId: payload.sessionId,
        };
        await SessionModel.updateActivity(payload.sessionId);
      }
    }

    next();
  } catch (error) {
    // Silently fail for optional authentication
    next();
  }
};
