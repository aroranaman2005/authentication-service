import express, { Application } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import 'express-async-errors';
import { config } from './config';
import { logger } from './utils/logger';
import { generalLimiter } from './middleware/rateLimiter.middleware';
import { errorHandler, notFoundHandler } from './middleware/error.middleware';
import authRoutes from './routes/auth.routes';
import healthRoutes from './routes/health.routes';
import { SessionModel } from './models/session.model';
import { RefreshTokenModel } from './models/refreshToken.model';

const app: Application = express();

// Security middleware
app.use(helmet());
app.use(cors({
  origin: (origin, callback) => {
    // Allow requests from file:// (local HTML files) and configured origins
    if (!origin || origin === 'null' || config.cors.origin.includes(origin)) {
      callback(null, true);
    } else {
      callback(null, true); // For development, allow all origins
    }
  },
  credentials: true,
}));

// Body parsing middleware
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Rate limiting
app.use(generalLimiter);

// Request logging
app.use((req, _res, next) => {
  logger.info('Incoming request', {
    method: req.method,
    path: req.path,
    ip: req.ip,
    userAgent: req.get('user-agent'),
  });
  next();
});

// Routes
app.use('/api/health', healthRoutes);
app.use('/api/auth', authRoutes);

// Root endpoint
app.get('/', (_req, res) => {
  res.json({
    service: 'Authentication Service',
    version: '1.0.0',
    status: 'running',
    endpoints: {
      health: '/api/health',
      auth: '/api/auth',
    },
  });
});

// Error handlers
app.use(notFoundHandler);
app.use(errorHandler);

// Cleanup job - runs every hour
const cleanupJob = () => {
  setInterval(async () => {
    try {
      logger.info('Running cleanup job...');
      await SessionModel.cleanupExpiredSessions();
      await RefreshTokenModel.cleanupExpiredTokens();
      logger.info('Cleanup job completed');
    } catch (error) {
      logger.error('Cleanup job failed:', error);
    }
  }, 60 * 60 * 1000); // 1 hour
};

// Start server
const startServer = async () => {
  try {
    const PORT = config.server.port;

    app.listen(PORT, () => {
      logger.info(`Server running on port ${PORT}`);
      logger.info(`Environment: ${config.server.nodeEnv}`);
      logger.info(`API Documentation: http://localhost:${PORT}/`);
      
      // Start cleanup job
      cleanupJob();
    });
  } catch (error) {
    logger.error('Failed to start server:', error);
    process.exit(1);
  }
};

// Graceful shutdown
process.on('SIGTERM', () => {
  logger.info('SIGTERM signal received: closing HTTP server');
  process.exit(0);
});

process.on('SIGINT', () => {
  logger.info('SIGINT signal received: closing HTTP server');
  process.exit(0);
});

// Handle uncaught exceptions
process.on('uncaughtException', (error) => {
  logger.error('Uncaught Exception:', error);
  process.exit(1);
});

process.on('unhandledRejection', (reason, promise) => {
  logger.error('Unhandled Rejection at:', promise, 'reason:', reason);
  process.exit(1);
});

startServer();

export default app;
