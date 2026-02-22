import { Router } from 'express';
import { AuthController } from '../controllers/auth.controller';
import { authenticate } from '../middleware/auth.middleware';
import { validate } from '../middleware/validator.middleware';
import { authLimiter, strictLimiter } from '../middleware/rateLimiter.middleware';
import {
  registerValidation,
  loginValidation,
  refreshTokenValidation,
  changePasswordValidation,
  sessionIdValidation,
} from '../validators/auth.validator';

const router = Router();

// Public routes
router.post(
  '/register',
  authLimiter,
  validate(registerValidation),
  AuthController.register
);

router.post(
  '/login',
  authLimiter,
  validate(loginValidation),
  AuthController.login
);

router.post(
  '/refresh',
  strictLimiter,
  validate(refreshTokenValidation),
  AuthController.refreshToken
);

// Protected routes
router.post(
  '/logout',
  authenticate,
  AuthController.logout
);

router.post(
  '/logout-all',
  authenticate,
  strictLimiter,
  AuthController.logoutAllDevices
);

router.get(
  '/sessions',
  authenticate,
  AuthController.getSessions
);

router.delete(
  '/sessions/:sessionId',
  authenticate,
  validate(sessionIdValidation),
  AuthController.revokeSession
);

router.post(
  '/change-password',
  authenticate,
  strictLimiter,
  validate(changePasswordValidation),
  AuthController.changePassword
);

router.get(
  '/profile',
  authenticate,
  AuthController.getProfile
);

export default router;
