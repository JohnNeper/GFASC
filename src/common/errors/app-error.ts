export class AppError extends Error {
  public readonly statusCode: number;
  public readonly isOperational: boolean;
  public readonly details?: unknown;
  public readonly code?: string;

  constructor(message: string, statusCode = 400, details?: unknown, code?: string) {
    super(message);
    this.statusCode = statusCode;
    this.isOperational = true;
    this.details = details;
    this.code = code;

    Object.setPrototypeOf(this, new.target.prototype);
    Error.captureStackTrace(this, this.constructor);
  }
}

export class NotFoundError extends AppError {
  constructor(message = 'Ressource non trouvée', code = 'NOT_FOUND') {
    super(message, 404, undefined, code);
  }
}

export class BadRequestError extends AppError {
  constructor(message = 'Requête invalide', details?: unknown, code = 'BAD_REQUEST') {
    super(message, 400, details, code);
  }
}

export class UnauthorizedError extends AppError {
  constructor(message = 'Accès non autorisé ou session expirée', code = 'UNAUTHORIZED') {
    super(message, 401, undefined, code);
  }
}

export class ForbiddenError extends AppError {
  constructor(message = 'Action non autorisée pour ce profil', code = 'FORBIDDEN', details?: unknown) {
    super(message, 403, details, code);
  }
}

export class ConflictError extends AppError {
  constructor(message = 'Conflit : cette ressource existe déjà', code = 'CONFLICT') {
    super(message, 409, undefined, code);
  }
}

export class ValidationError extends AppError {
  constructor(message = 'Données transmises invalides', details?: unknown, code = 'VALIDATION_ERROR') {
    super(message, 422, details, code);
  }
}
