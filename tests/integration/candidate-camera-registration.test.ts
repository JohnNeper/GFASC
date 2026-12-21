import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { AddressInfo } from 'node:net';
import { createApp, resetRateLimitStore } from '../../src/app.js';
import { prisma } from '../../src/lib/prisma.js';
import { config } from '../../src/config/env.js';

describe('Integration — Inscription Candidat avec Capture Photo Caméra Nominative', () => {
  const tag = `cam_${Date.now().toString(36)}_${crypto.randomInt(100, 999)}`;
  const candEmail = `${tag}@applicant.test`;
  let server: http.Server;
  let apiBase = '';
  let createdStoragePath = '';

  before(async () => {
    resetRateLimitStore();
    server = http.createServer(createApp());
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address() as AddressInfo;
    apiBase = `http://127.0.0.1:${addr.port}/api/v1`;
    await prisma.$queryRaw`SELECT 1`;
  });

  after(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()));
    try {
      const user = await prisma.user.findUnique({
        where: { email: candEmail },
        include: { candidateProfile: true }
      });
      if (user?.candidateProfile) {
        await prisma.candidateDocument.deleteMany({ where: { candidateId: user.candidateProfile.id } });
        await prisma.candidateProfile.deleteMany({ where: { id: user.candidateProfile.id } });
      }
      if (user) {
        await prisma.notification.deleteMany({ where: { userId: user.id } });
        await prisma.user.delete({ where: { id: user.id } });
      }
      await prisma.auditLog.deleteMany({ where: { actorEmail: candEmail } });
      if (createdStoragePath) {
        await fs.unlink(createdStoragePath).catch(() => {});
      }
    } catch {
      // ignore cleanup failures
    }
    await prisma.$disconnect();
  });

  it('enregistre la photo réelle capturée par caméra avec le nom du candidat (disque + PostgreSQL FACE_PHOTO)', async () => {
    // Buffer JPEG minimal valide (signature FF D8 FF E0)
    const validJpeg = Buffer.from([
      0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00,
      0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9
    ]);

    const fd = new FormData();
    fd.append('firstName', 'Jean-Paul');
    fd.append('lastName', 'Mbarga Épée');
    fd.append('email', candEmail);
    fd.append('password', 'CamPass#2026!');
    fd.append('dateOfBirth', '1999-05-14');
    fd.append('nationality', 'CM');
    fd.append('residence', 'CM');
    fd.append('facePhoto', new Blob([validJpeg], { type: 'image/jpeg' }), 'camera_capture.jpg');

    const res = await fetch(`${apiBase}/auth/register`, {
      method: 'POST',
      body: fd
    });
    const body = (await res.json()) as any;
    assert.equal(res.status, 201);
    assert.ok(body.data.facePhoto, 'La réponse doit inclure la photo enregistrée');
    assert.match(body.data.facePhoto.fileName, /^Jean_Paul_Mbarga_Epee_CAN-.*\.jpg$/);
    assert.ok(body.data.candidate.avatarUrl.startsWith('/uploads/candidates/photos/Jean_Paul_Mbarga_Epee_'));

    // Vérification physique du fichier sauvegardé sur disque
    const rel = body.data.candidate.avatarUrl.replace(/^\/uploads\//, '');
    createdStoragePath = path.resolve(config.uploadDir, rel);
    const stat = await fs.stat(createdStoragePath);
    assert.ok(stat.size >= validJpeg.length);

    // Vérification PostgreSQL : CandidateDocument de type FACE_PHOTO
    const dbDoc = await prisma.candidateDocument.findUnique({ where: { id: body.data.facePhoto.id } });
    assert.ok(dbDoc);
    assert.equal(dbDoc.type, 'FACE_PHOTO');
    assert.equal(dbDoc.fileName, body.data.facePhoto.fileName);
    assert.equal((dbDoc.ocrData as any)?.captureMethod, 'LIVE_CAMERA_REGISTRATION');
  });

  it('rejette un fichier falsifié déguisé en image JPEG lors de l’inscription (HTTP 422)', async () => {
    const fd = new FormData();
    fd.append('firstName', 'Fake');
    fd.append('lastName', 'Upload');
    fd.append('email', `fake_${tag}@applicant.test`);
    fd.append('password', 'FakePass#2026!');
    fd.append('dateOfBirth', '1999-05-14');
    fd.append('nationality', 'CM');
    fd.append('residence', 'CM');
    fd.append('facePhoto', new Blob(['<script>alert(1)</script>'], { type: 'image/jpeg' }), 'fake.jpg');

    const res = await fetch(`${apiBase}/auth/register`, {
      method: 'POST',
      body: fd
    });
    assert.equal(res.status, 422);
  });
});
