import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import { AddressInfo } from 'node:net';
import { createApp, resetRateLimitStore } from '../../src/app.js';
import { prisma } from '../../src/lib/prisma.js';
import { config } from '../../src/config/env.js';
import { hashPassword } from '../../src/common/utils/password.js';
import { BankStatus, UserRole } from '@prisma/client';

async function reqJson(url: string, options: RequestInit = {}) {
  const res = await fetch(url, options);
  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text };
  }
  return { status: res.status, ok: res.ok, json };
}

describe('Integration — Convention GFASC <-> Banque, Authentification Documents & RBAC Recouvrement', () => {
  const unique = `conv_${Date.now().toString(36)}_${crypto.randomInt(100, 999)}`;
  const bankEmail = `${unique}.officer@partnerbank.test`;
  const bankPassword = 'BankPassword#2026!';
  const candidateEmail = `${unique}.candidate@applicant.test`;
  const candidatePassword = 'CandPassword#2026!';

  let server: http.Server;
  let apiBase = '';
  let bankId = '';
  let bankToken = '';
  let adminToken = '';
  let candidateToken = '';
  let caseId = '';
  let uploadedDocId = '';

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

    // 1. Admin Vault 3FA Login
    const adminLogin = await reqJson(`${apiBase}/auth/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: config.adminEmail,
        password: config.adminPassword,
        accessKey: config.adminAccessKey
      })
    });
    assert.equal(adminLogin.status, 200);
    adminToken = adminLogin.json.data.token;

    // 2. Create ACTIVE partner bank + compliance officer
    const bank = await prisma.bankInstitution.create({
      data: {
        code: `BNK_${unique.toUpperCase()}`,
        name: `Banque Partenaire ${unique}`,
        country: 'CM',
        swiftCode: `BK${crypto.randomInt(100000, 999999)}CM`,
        licenseNumber: `COBAC-${unique}`,
        hqAddress: 'Boulevard de la Liberté, Douala, Cameroun',
        representativeName: 'Jean-Paul Directeur',
        representativeTitle: 'Directeur Conformité',
        representativeEmail: bankEmail,
        kybReference: `KYB-${unique.toUpperCase()}`,
        status: BankStatus.ACTIVE,
        reviewedByEmail: config.adminEmail,
        reviewedAt: new Date()
      }
    });
    bankId = bank.id;

    await prisma.user.create({
      data: {
        email: bankEmail,
        password: await hashPassword(bankPassword),
        fullName: 'Jean-Paul Directeur',
        role: UserRole.BANK_AGENT,
        bankId: bank.id
      }
    });

    const bankLogin = await reqJson(`${apiBase}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: bankEmail, password: bankPassword })
    });
    assert.equal(bankLogin.status, 200);
    bankToken = bankLogin.json.data.token;

    // 3. Register candidate, create application linked to this bank, upload real PDF document
    const candReg = await reqJson(`${apiBase}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: candidateEmail,
        password: candidatePassword,
        firstName: 'Amina',
        lastName: 'Ndiaye',
        dateOfBirth: '1998-04-12',
        nationality: 'CM',
        countryOfResidence: 'CM'
      })
    });
    assert.equal(candReg.status, 201);
    candidateToken = candReg.json.data.token;

    const appRes = await reqJson(`${apiBase}/applications`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${candidateToken}`
      },
      body: JSON.stringify({
        applicationType: 'STUDY',
        holder: 'SELF',
        bankId,
        bankName: bank.name,
        accountNumber: '10005-00012-09988776655-44',
        currency: 'XAF',
        fundSource: 'Épargne personnelle',
        school: 'Université de Montréal',
        applicantFirstName: 'Amina',
        applicantLastName: 'Ndiaye',
        applicantPassportNumber: `CM${crypto.randomInt(100000, 999999)}`
      })
    });
    assert.equal(appRes.status, 201);
    caseId = appRes.json.data.id;

    const fd = new FormData();
    fd.append('category', 'BANK_STATEMENT_6M');
    const pdfBlob = new Blob(['%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n'], {
      type: 'application/pdf'
    });
    fd.append('file', pdfBlob, 'releve_6mois.pdf');

    const docRes = await reqJson(`${apiBase}/documents`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${candidateToken}` },
      body: fd
    });
    assert.equal(docRes.status, 201);
    uploadedDocId = docRes.json.data.id;
  });

  after(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()));
    try {
      await prisma.auditLog.deleteMany({
        where: { OR: [{ entityId: bankId }, { actorEmail: bankEmail }] }
      });
      await prisma.notification.deleteMany({
        where: { title: { contains: unique } }
      });
      if (caseId) {
        await prisma.candidateDocument.deleteMany({ where: { applicationId: caseId } });
        await prisma.candidateApplication.deleteMany({ where: { id: caseId } });
      }
      const candUser = await prisma.user.findUnique({ where: { email: candidateEmail } });
      if (candUser) {
        await prisma.candidateDocument.deleteMany({
          where: { candidate: { userId: candUser.id } }
        });
        await prisma.candidateProfile.deleteMany({ where: { userId: candUser.id } });
        await prisma.notification.deleteMany({ where: { userId: candUser.id } });
        await prisma.user.delete({ where: { id: candUser.id } });
      }
      await prisma.user.deleteMany({ where: { email: bankEmail } });
      if (bankId) {
        await prisma.bankInstitution.deleteMany({ where: { id: bankId } });
      }
    } catch {
      // ignore cleanup failures
    }
    await prisma.$disconnect();
  });

  it('retourne la Convention bilingue (11 articles) personnalisée et enregistre sa contresignature SHA-256', async () => {
    const getRes = await reqJson(`${apiBase}/bank/convention`, {
      headers: { Authorization: `Bearer ${bankToken}` }
    });
    assert.equal(getRes.status, 200);
    const conv = getRes.json.data;
    assert.ok(conv.conventionRef.startsWith('CONV-GFASC-'));
    assert.ok(conv.bankParty.legalName.includes(unique));
    assert.equal(conv.articles.length, 11);
    assert.equal(conv.acceptance.signed, false);

    const signRes = await reqJson(`${apiBase}/bank/convention/accept`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bankToken}`
      },
      body: JSON.stringify({
        signatoryName: 'Jean-Paul Directeur',
        signatoryTitle: 'Directeur Conformité & Risques',
        city: 'Douala'
      })
    });
    assert.equal(signRes.status, 201);
    assert.equal(signRes.json.data.acceptance.signed, true);
    assert.match(signRes.json.data.acceptance.sealHash, /^SHA256-/);

    // L'Admin GFASC peut vérifier le statut signé de la Convention de cette banque
    const adminConv = await reqJson(`${apiBase}/admin/banks/${bankId}/convention`, {
      headers: { Authorization: `Bearer ${adminToken}` }
    });
    assert.equal(adminConv.status, 200);
    assert.equal(adminConv.json.data.acceptance.signed, true);
    assert.equal(adminConv.json.data.acceptance.signatoryName, 'Jean-Paul Directeur');
  });

  it('liste les documents candidats de la banque et permet de les authentifier pièce par pièce', async () => {
    const listRes = await reqJson(`${apiBase}/bank/documents`, {
      headers: { Authorization: `Bearer ${bankToken}` }
    });
    assert.equal(listRes.status, 200);
    assert.ok(listRes.json.data.summary.total >= 1);

    const targetDoc = listRes.json.data.documents.find((d: any) => d.id === uploadedDocId);
    assert.ok(targetDoc, 'Le document candidat doit apparaître dans le poste banque');
    assert.equal(targetDoc.bankReview.status, 'PENDING');

    const verifyRes = await reqJson(
      `${apiBase}/bank/cases/${caseId}/documents/${uploadedDocId}/verify`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${bankToken}`
        },
        body: JSON.stringify({
          status: 'VERIFIED',
          note: 'Relevé 6 mois authentifié conforme aux écritures bancaires.'
        })
      }
    );
    assert.equal(verifyRes.status, 200);

    const afterRes = await reqJson(`${apiBase}/bank/documents?status=VERIFIED`, {
      headers: { Authorization: `Bearer ${bankToken}` }
    });
    assert.equal(afterRes.status, 200);
    const verifiedDoc = afterRes.json.data.documents.find((d: any) => d.id === uploadedDocId);
    assert.ok(verifiedDoc);
    assert.equal(verifiedDoc.bankReview.status, 'VERIFIED');
  });

  it('interdit à un officier bancaire d’émettre un Accusé de Réception GFASC (HTTP 403)', async () => {
    const res = await reqJson(`${apiBase}/recovery/cases/non-existent/ar`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bankToken}`
      },
      body: JSON.stringify({
        complianceStatus: 'FULL_COMPLIANCE',
        remarks: 'Tentative non autorisée'
      })
    });
    assert.equal(res.status, 403);
  });
});
