import { Response } from 'express';

export function sendSuccess<T>(
  res: Response,
  data: T,
  message = 'Opération effectuée avec succès',
  statusCode = 200
): void {
  res.status(statusCode).json({
    success: true,
    message,
    data
  });
}

export function sendCreated<T>(
  res: Response,
  data: T,
  message = 'Création effectuée avec succès'
): void {
  sendSuccess(res, data, message, 201);
}
