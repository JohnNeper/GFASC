import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { AddressInfo } from 'node:net';
import { createApp, resetRateLimitStore } from '../../src/app.js';
import { prisma } from '../../src/lib/prisma.js';
import { config } from '../../src/config/env.js';

async function reqJson(url: string, options: RequestInit = {}) {
  const res = await fetch(url, options);
  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  return { status: res.status, ok: res.ok, headers: res.headers, json };
}

describe('Functional E2E — Workflow Candidat Complet (Inscription, OTP, Mandat, Upload, Paiement & RVD Public)', () => {
  const tag = `${Date.now()}_${crypto.randomInt(1000, 9999)}`;
  const candEmail = `sdlc_cand_${tag}@gfasc-sdlc.local`;
  const candPass = 'CandSdlc2026!';
  const passportNumber = 'CM55667788';

  let server: http.Server;
  let apiBase = '';
  let bankId: string | null = null;
  let candUserId: string | null = null;
  let candProfileId: string | null = null;
  let appId: string | null = null;
  let appRef: string | null = null;
  let candRef: string | null = null;
  const createdFiles: string[] = [];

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
      if (candProfileId) {
        await prisma.candidateDocument.deleteMany({ where: { candidateId: candProfileId } });
      }
      if (appId) {
        await prisma.candidateApplication.deleteMany({ where: { id: appId } });
      }
      if (candProfileId) {
        await prisma.candidateProfile.deleteMany({ where: { id: candProfileId } });
      }
      await prisma.notification.deleteMany({
        where: {
          OR: [
            ...(candUserId ? [{ userId: candUserId }] : []),
            ...(appRef ? [{ title: { contains: appRef } }] : [])
          ]
        }
      });
      await prisma.emailLog.deleteMany({
        where: {
          OR: [{ to: candEmail }, ...(appRef ? [{ entityId: appRef }] : [])]
        }
      });
      await prisma.auditLog.deleteMany({
        where: {
          OR: [
            { actorEmail: candEmail },
            ...(appRef ? [{ entityId: appRef }] : []),
            ...(candRef ? [{ entityId: candRef }] : [])
          ]
        }
      });
      await prisma.user.deleteMany({ where: { email: candEmail } });
      if (bankId) {
        await prisma.bankInstitution.deleteMany({ where: { id: bankId } });
      }
    } finally {
      for (const fp of createdFiles) {
        try {
          await fs.unlink(fp);
        } catch {}
      }
      await prisma.$disconnect();
    }
  });

  it('couvre le cycle complet candidat de l’inscription OTP jusqu’à la vérification publique RVD et challenge passeport', async () => {
    // Banque partenaire active dédiée au test
    const bank = await prisma.bankInstitution.create({
      data: {
        code: `SDLC-CBK-${tag.slice(-5)}`,
        name: `Banque Candidat SDLC ${tag}`,
        initials: 'CBK',
        country: 'CM',
        swiftCode: `CBKCMCX${tag.slice(-4)}`,
        licenseNumber: `LIC-CBK-${tag}`,
        representativeEmail: `rep_${tag}@gfasc-sdlc.local`,
        representativeName: 'Resp Conformité CBK',
        currencies: ['XAF', 'CAD'],
        accountTypes: ['Épargne', 'Compte Courant'],
        status: 'ACTIVE'
      }
    });
    bankId = bank.id;

    // 1. Inscription candidat
    const regRes = await reqJson(`${apiBase}/auth/candidate/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: candEmail,
        password: candPass,
        firstName: 'Clarisse',
        lastName: 'Ndongo',
        dateOfBirth: '1999-09-10',
        nationality: 'CM',
        residence: 'CM',
        phone: '+237699001122',
        passportNumber
      })
    });
    assert.equal(regRes.status, 201, `Candidate register failed: ${JSON.stringify(regRes.json)}`);

    // Récupérer l'OTP réel généré en base et rejeter un code invalide
    const dbUser = await prisma.user.findUnique({
      where: { email: candEmail },
      include: { candidateProfile: true }
    });
    assert.ok(dbUser?.candidateProfile?.verificationCode);
    candUserId = dbUser.id;
    candProfileId = dbUser.candidateProfile.id;
    candRef = dbUser.candidateProfile.reference;

    const badOtp = await reqJson(`${apiBase}/auth/verify-email`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: candEmail, code: '000000' })
    });
    assert.equal(badOtp.ok, false);

    const goodOtp = await reqJson(`${apiBase}/auth/verify-email`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: candEmail, code: dbUser.candidateProfile.verificationCode })
    });
    assert.equal(goodOtp.status, 200);
    const token = goodOtp.json?.data?.token as string;
    assert.ok(token);

    // 2. Étape 1 personnelle & soumission du dossier
    const step1 = await reqJson(`${apiBase}/portal/step1-personal`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        firstName: 'Clarisse',
        lastName: 'Ndongo',
        dateOfBirth: '1999-09-10',
        nationality: 'CM',
        residence: 'CM',
        phone: '+237699001122',
        passportNumber
      })
    });
    assert.equal(step1.status, 200);

    const submitApp = await reqJson(`${apiBase}/applications`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        holder: 'SELF',
        applicationType: 'Permis d’études',
        school: 'Université Laval',
        bankId: bank.id,
        accountNumber: 'CM21-55443322-99',
        fundSource: 'Épargne personnelle',
        applicant: {
          firstName: 'Clarisse',
          lastName: 'Ndongo',
          dateOfBirth: '1999-09-10',
          passportNumber
        }
      })
    });
    assert.equal(submitApp.ok, true, `Submit app failed: ${JSON.stringify(submitApp.json)}`);
    appId = submitApp.json?.data?.id || null;
    appRef = submitApp.json?.data?.caseNumber || submitApp.json?.data?.reference || null;
    assert.ok(appId && appRef);

    // 3. Signature mandat + rejet fichier spoofé (422) + upload réel PDF & PNG + téléchargement exact + paiement
    const mandate = await reqJson(`${apiBase}/mandates/sign`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ signature: 'Clarisse Ndongo' })
    });
    assert.equal(mandate.status, 200);

    const spoofFd = new FormData();
    spoofFd.append('category', 'BANK_STATEMENT_6M');
    spoofFd.append(
      'file',
      new Blob([Buffer.from('<script>alert(1)</script>', 'utf8')], { type: 'application/pdf' }),
      'spoof-stmt.pdf'
    );
    const spoofUpload = await reqJson(`${apiBase}/documents`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: spoofFd
    });
    assert.equal(spoofUpload.status, 422);

    const pdfBytes = Buffer.from(`%PDF-1.4\n% CAND SDLC ${tag}\n%%EOF\n`, 'utf8');
    const fd1 = new FormData();
    fd1.append('category', 'BANK_STATEMENT_6M');
    fd1.append('file', new Blob([pdfBytes], { type: 'application/pdf' }), 'releve-cand.pdf');
    const up1 = await reqJson(`${apiBase}/documents`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: fd1
    });
    assert.equal(up1.ok, true);
    const doc1Id = up1.json?.data?.id as string;

    const docsInDb = await prisma.candidateDocument.findMany({ where: { candidateId: candProfileId } });
    for (const d of docsInDb) {
      if (d.storageKey) createdFiles.push(path.resolve(config.uploadDir, d.storageKey));
    }

    const dl1 = await fetch(`${apiBase}/documents/${doc1Id}/download`, {
      headers: { Authorization: `Bearer ${token}` }
    });
    assert.equal(dl1.status, 200);
    assert.equal(Buffer.compare(Buffer.from(await dl1.arrayBuffer()), pdfBytes), 0);

    // Sans attestation de solde (BALANCE_CERTIFICATE), /documents/confirm doit refuser avec 400
    const incompleteConfirm = await reqJson(`${apiBase}/documents/confirm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({})
    });
    assert.equal(incompleteConfirm.status, 400);

    // Upload réel de l'attestation de solde (PNG valide)
    const pngBytes = Buffer.from(
      '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
      'hex'
    );
    const fd2 = new FormData();
    fd2.append('category', 'BALANCE_CERTIFICATE');
    fd2.append('file', new Blob([pngBytes], { type: 'image/png' }), 'attestation-solde.png');
    const up2 = await reqJson(`${apiBase}/documents`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: fd2
    });
    assert.equal(up2.ok, true);

    const updatedDocs = await prisma.candidateDocument.findMany({ where: { candidateId: candProfileId } });
    for (const d of updatedDocs) {
      if (d.storageKey) {
        const diskPath = path.resolve(config.uploadDir, d.storageKey);
        if (!createdFiles.includes(diskPath)) createdFiles.push(diskPath);
      }
    }

    const confirmDocs = await reqJson(`${apiBase}/documents/confirm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({})
    });
    assert.equal(confirmDocs.status, 200);

    const pay = await reqJson(`${apiBase}/payments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ amount: 350, currency: 'CAD', method: 'CARD' })
    });
    assert.equal(pay.status, 200);
    assert.equal(pay.json?.data?.status, 'SUCCESS');

    const portalRes = await reqJson(`${apiBase}/portal`, {
      headers: { Authorization: `Bearer ${token}` }
    });
    assert.equal(portalRes.status, 200);
    const portalCase = portalRes.json?.data?.case || portalRes.json?.data?.cases?.[0];
    assert.equal(portalCase?.status, 'WAITING_BANK');

    // 4. Vérification RVD publique et challenge passeport après délivrance simulée en base pour le dossier SDLC
    const certRef = `RVD-SDLC-${tag.slice(-6)}`;
    await prisma.candidateApplication.update({
      where: { id: appId },
      data: {
        status: 'COMPLETED',
        cadBalance: 24500,
        localBalance: 11025000,
        currency: 'XAF',
        exchangeRate: 450,
        certificateRef: certRef,
        certificateHash: crypto.createHash('sha256').update(certRef).digest('hex'),
        certificateIssuedAt: new Date(),
        certificateExpiresAt: new Date(Date.now() + 90 * 24 * 60 * 60 * 1000),
        certificateStatus: 'VALID'
      }
    });

    const pubVerify = await reqJson(`${apiBase}/public/verify/${encodeURIComponent(certRef)}`);
    assert.equal(pubVerify.status, 200);
    assert.equal(pubVerify.json?.data?.document?.reference, certRef);

    const badChall = await reqJson(`${apiBase}/public/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reference: certRef, suffix: '0000' })
    });
    assert.equal(badChall.ok, false);

    const goodChall = await reqJson(`${apiBase}/public/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reference: certRef, suffix: '7788' })
    });
    assert.equal(goodChall.status, 200);
    assert.equal(goodChall.json?.data?.extended?.firstName, 'Clarisse');
  });
});
