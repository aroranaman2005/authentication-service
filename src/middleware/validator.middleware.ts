import { Request, Response, NextFunction } from 'express';
import { validationResult, ValidationChain } from 'express-validator';
import { logger } from '../utils/logger';

export const validate = (validations: ValidationChain[]) => {
  return async (req: Request, res: Response, next: NextFunction) => {
    await Promise.all(validations.map(validation => validation.run(req)));

    const errors = validationResult(req);
    if (errors.isEmpty()) {
      return next();
    }

    const extractedErrors: any[] = [];
    errors.array().map(err => extractedErrors.push({ 
      field: (err as any).path, 
      message: err.msg 
    }));

    logger.warn('Validation failed', { errors: extractedErrors, path: req.path });

    res.status(400).json({
      error: 'Validation failed',
      details: extractedErrors,
    });
  };
};
