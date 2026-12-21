import path from 'path';
import { config } from '../../config/env.js';
import { ForbiddenError, ValidationError } from '../errors/app-error.js';

/**
 * Contrôle strict des signatures binaires (Magic Bytes) pour empêcher l'usurpation d'extension/MIME
 */
export function assertValidMagicBytes(buffer: Buffer | undefined, declaredMimeType: string): void {
  if (!buffer || buffer.length < 4) {
    throw new ValidationError(
      'Le contenu réel du fichier est vide ou invalide (contrôle signature binaire échoué).'
    );
  }

  const mime = (declaredMimeType || '').toLowerCase().split(';')[0]!.trim();

  if (mime === 'application/pdf') {
    const isPdf = buffer.length >= 5 && buffer.subarray(0, 5).toString('ascii') === '%PDF-';
    if (!isPdf) {
      throw new ValidationError(
        'Le contenu réel du fichier ne correspond pas au format déclaré (contrôle signature binaire échoué).'
      );
    }
    return;
  }

  if (mime === 'image/png') {
    const isPng =
      buffer.length >= 8 &&
      buffer[0] === 0x89 &&
      buffer[1] === 0x50 &&
      buffer[2] === 0x4e &&
      buffer[3] === 0x47 &&
      buffer[4] === 0x0d &&
      buffer[5] === 0x0a &&
      buffer[6] === 0x1a &&
      buffer[7] === 0x0a;
    if (!isPng) {
      throw new ValidationError(
        'Le contenu réel du fichier ne correspond pas au format déclaré (contrôle signature binaire échoué).'
      );
    }
    return;
  }

  if (mime === 'image/jpeg' || mime === 'image/jpg') {
    const isJpeg = buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
    if (!isJpeg) {
      throw new ValidationError(
        'Le contenu réel du fichier ne correspond pas au format déclaré (contrôle signature binaire échoué).'
      );
    }
    return;
  }

  if (mime === 'image/webp') {
    const isWebp =
      buffer.length >= 12 &&
      buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buffer.subarray(8, 12).toString('ascii') === 'WEBP';
    if (!isWebp) {
      throw new ValidationError(
        'Le contenu réel du fichier ne correspond pas au format déclaré (contrôle signature binaire échoué).'
      );
    }
    return;
  }

  throw new ValidationError(
    `Type de fichier non pris en charge (${declaredMimeType}). Formats acceptés : PDF, PNG, JPEG, WEBP.`
  );
}

/**
 * Résout un chemin physique dans le répertoire uploads en bloquant toute traversée de chemin
 */
export function resolveUploadDiskPath(storageKey?: string | null): string {
  if (!storageKey) {
    throw new ForbiddenError('Chemin de stockage introuvable.');
  }
  const cleanKey = storageKey.replace(/^\/+/, '').replace(/^uploads\//, '');
  const uploadRoot = path.resolve(config.uploadDir);
  const resolved = path.resolve(uploadRoot, cleanKey);
  if (!resolved.startsWith(uploadRoot + path.sep)) {
    throw new ForbiddenError('Accès au fichier refusé par sécurité (path traversal bloqué).');
  }
  return resolved;
}
