import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { assertValidMagicBytes, resolveUploadDiskPath } from '../../src/common/utils/file-security.js';
import { config } from '../../src/config/env.js';

describe('Unit — File Security (Magic Bytes & Path Traversal)', () => {
  it('accepte un vrai PDF (%PDF-)', () => {
    const pdf = Buffer.from('%PDF-1.4\n%GFASC\n1 0 obj\n<<>>\nendobj\n%%EOF', 'ascii');
    assert.doesNotThrow(() => assertValidMagicBytes(pdf, 'application/pdf'));
  });

  it('accepte un vrai PNG (signature 89 50 4E 47 0D 0A 1A 0A)', () => {
    const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
    assert.doesNotThrow(() => assertValidMagicBytes(png, 'image/png'));
  });

  it('accepte un vrai JPEG (FF D8 FF) et WEBP (RIFF...WEBP)', () => {
    const jpg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
    const webp = Buffer.from('RIFF\x24\x00\x00\x00WEBPVP8 ', 'latin1');
    assert.doesNotThrow(() => assertValidMagicBytes(jpg, 'image/jpeg'));
    assert.doesNotThrow(() => assertValidMagicBytes(webp, 'image/webp'));
  });

  it('rejette un fichier HTML/script déguisé en application/pdf (HTTP 422 ValidationError)', () => {
    const spoofed = Buffer.from('<!doctype html><html><script>alert(1)</script></html>', 'utf8');
    assert.throws(
      () => assertValidMagicBytes(spoofed, 'application/pdf'),
      (err: any) => err?.statusCode === 422 && err?.code === 'VALIDATION_ERROR'
    );
  });

  it('rejette un buffer vide, trop court ou un type MIME non autorisé', () => {
    assert.throws(
      () => assertValidMagicBytes(Buffer.from('ab'), 'application/pdf'),
      (err: any) => err?.statusCode === 422
    );
    assert.throws(
      () => assertValidMagicBytes(Buffer.from('MZ\x90\x00\x03\x00'), 'application/x-msdownload'),
      (err: any) => err?.statusCode === 422
    );
  });

  it('résout un chemin dans uploads/ et bloque toute tentative de path traversal', () => {
    const uploadRoot = path.resolve(config.uploadDir);
    const ok = resolveUploadDiskPath('/uploads/bcl/2026/bcl-signed.pdf');
    assert.ok(ok.startsWith(uploadRoot + path.sep));
    assert.ok(ok.endsWith(path.join('bcl', '2026', 'bcl-signed.pdf')));

    assert.throws(
      () => resolveUploadDiskPath('../../etc/passwd'),
      (err: any) => err?.statusCode === 403
    );
    assert.throws(
      () => resolveUploadDiskPath(null),
      (err: any) => err?.statusCode === 403
    );
  });
});
