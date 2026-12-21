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
import { hashPassword } from '../../src/common/utils/password.js';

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

describe('Functional E2E — Workflow Complet Institution Bancaire (KYB, Audit Pièces, BCL & Analytics)', () => {
  const tag = `${Date.now()}_${crypto.randomInt(1000, 9999)}`;
  const bankEmail = `sdlc_bank_${tag}@gfasc-sdlc.local`;
  const agent2Email = `sdlc_bank_ag2_${tag}@gfasc-sdlc.local`;
  const candEmail = `sdlc_bank_cand_${tag}@gfasc-sdlc.local`;
  const oldBankPwd = 'BankSdlcInit123!';
  const newBankPwd = 'BankSdlcRotated456!';

  let server: http.Server;
  let apiBase = '';
  let bankId: string | null = null;
  let bankUserId: string | null = null;
  let candUserId: string | null = null;
  let candProfileId: string | null = null;
  let appId: string | null = null;
  let appRef: string | null = null;
  let candRef: string | null = null;
  const filesToDelete: string[] = [];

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
      const emails = [bankEmail, agent2Email, candEmail];
      const entityIds = [bankId, appRef, candRef].filter(Boolean) as string[];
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
            ...(bankUserId ? [{ userId: bankUserId }] : []),
            ...(appRef ? [{ title: { contains: appRef } }] : [])
          ]
        }
      });
      await prisma.emailLog.deleteMany({
        where: {
          OR: [{ to: { in: emails } }, ...(appRef ? [{ entityId: appRef }] : [])]
        }
      });
      await prisma.auditLog.deleteMany({
        where: {
          OR: [
            { actorEmail: { in: emails } },
            ...(entityIds.length > 0 ? [{ entityId: { in: entityIds } }] : [])
          ]
        }
      });
      await prisma.user.deleteMany({ where: { email: { in: emails } } });
      if (bankId) {
        await prisma.bankInstitution.deleteMany({ where: { id: bankId } });
      }
    } finally {
      for (const fp of filesToDelete) {
        try {
          await fs.unlink(fp);
        } catch {}
      }
      await prisma.$disconnect();
    }
  });

  it('couvre le cycle complet banque : enrôlement KYB, agents, revue pièces, clarification, BCL crypto, analytics & verrou COMPLETED', async () => {
    // 1. Rejeter licence falsifiée lors de l'enrôlement banque -> 422
    const spoofBankFd = new FormData();
    spoofBankFd.append('name', `Banque Fake PDF ${tag}`);
    spoofBankFd.append('country', 'CM');
    spoofBankFd.append('swiftCode', `FAK${tag.slice(-5)}`);
    spoofBankFd.append('licenseNumber', `LIC-FAKE-${tag}`);
    spoofBankFd.append('email', `fake_${bankEmail}`);
    spoofBankFd.append('password', oldBankPwd);
    spoofBankFd.append('contactName', 'Test Fake');
    spoofBankFd.append(
      'licenseFile',
      new Blob([Buffer.from('<html>not a pdf</html>', 'utf8')], { type: 'application/pdf' }),
      'spoof.pdf'
    );
    const spoofBankReg = await reqJson(`${apiBase}/auth/bank/register`, { method: 'POST', body: spoofBankFd });
    assert.equal(spoofBankReg.status, 422);

    // 2. Seed banque ACTIVE + officier + candidat + dossier en WAITING_BANK
    const bankHash = await hashPassword(oldBankPwd);
    const bank = await prisma.bankInstitution.create({
      data: {
        code: `SDLC-BK-${tag.slice(-5)}`,
        name: `Banque SDLC Partenaire ${tag}`,
        initials: 'SDLC',
        country: 'CM',
        swiftCode: `SDLCCMCX${tag.slice(-3)}`,
        licenseNumber: `LIC-SDLC-${tag}`,
        representativeEmail: bankEmail,
        representativeName: 'Directeur Conformité SDLC',
        currencies: ['XAF', 'CAD', 'EUR'],
        accountTypes: ['Compte Courant', 'Compte Bloqué Études'],
        status: 'ACTIVE'
      }
    });
    bankId = bank.id;

    const bankUser = await prisma.user.create({
      data: {
        email: bankEmail,
        password: bankHash,
        fullName: 'Directeur Conformité SDLC',
        role: 'BANK_AGENT',
        bankId: bank.id
      }
    });
    bankUserId = bankUser.id;

    const candUser = await prisma.user.create({
      data: {
        email: candEmail,
        password: await hashPassword('CandSdlcPass123!'),
        fullName: 'Paul SDLC',
        role: 'CANDIDATE'
      }
    });
    candUserId = candUser.id;
    candRef = `CAN-SDLC-${tag}`;

    const candProfile = await prisma.candidateProfile.create({
      data: {
        userId: candUser.id,
        reference: candRef,
        firstName: 'Paul',
        lastName: 'SDLC',
        dateOfBirth: new Date('1999-07-20'),
        nationality: 'CM',
        residenceCountry: 'CM',
        passportNumber: 'CM11223344',
        isEmailVerified: true,
        currentStep: 4
      }
    });
    candProfileId = candProfile.id;

    appRef = `CV-SDLC-${tag}`;
    const app = await prisma.candidateApplication.create({
      data: {
        reference: appRef,
        candidateId: candProfile.id,
        holder: 'SELF',
        applicationType: 'Permis d’études',
        school: 'Université de Montréal',
        applicantFirstName: 'Paul',
        applicantLastName: 'SDLC',
        applicantDateOfBirth: new Date('1999-07-20'),
        applicantPassportNumber: 'CM11223344',
        bankId: bank.id,
        bankName: bank.name,
        accountNumber: 'CM21-776655-01',
        fundSource: 'Épargne personnelle',
        mandateSigned: true,
        mandateSignedAt: new Date(),
        mandateSignature: 'Paul SDLC',
        mandateHash: 'SHA256-SDLCMANDATE',
        paymentStatus: 'PAID',
        paymentReceipt: `REC-SDLC-${tag.slice(-4)}`,
        status: 'WAITING_BANK'
      }
    });
    appId = app.id;

    // Upload document candidat réel
    const candLogin = await reqJson(`${apiBase}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: candEmail, password: 'CandSdlcPass123!', role: 'CANDIDATE' })
    });
    assert.equal(candLogin.status, 200);
    const candToken = candLogin.json?.data?.token;

    const realPdf = Buffer.from(`%PDF-1.4\n% SDLC BANK AUDIT ${tag}\n%%EOF\n`, 'utf8');
    const fd = new FormData();
    fd.append('category', 'BANK_STATEMENT_6M');
    fd.append('file', new Blob([realPdf], { type: 'application/pdf' }), 'releve-sdlc.pdf');
    const docRes = await reqJson(`${apiBase}/documents`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${candToken}` },
      body: fd
    });
    assert.equal(docRes.ok, true);
    const docId = docRes.json?.data?.id as string;
    const dbDoc = await prisma.candidateDocument.findUnique({ where: { id: docId } });
    if (dbDoc?.storageKey) {
      filesToDelete.push(path.resolve(config.uploadDir, dbDoc.storageKey));
    }

    // 3. Connexion banque + gestion agents + rotation mot de passe
    const bankLogin = await reqJson(`${apiBase}/auth/bank/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: bankEmail, password: oldBankPwd })
    });
    assert.equal(bankLogin.status, 200);
    let bankToken = bankLogin.json?.data?.token as string;

    const addAg = await reqJson(`${apiBase}/bank/agents`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bankToken}` },
      body: JSON.stringify({ fullName: 'Agent 2 SDLC', email: agent2Email, password: 'Ag2Password1!' })
    });
    assert.equal(addAg.status, 201);

    const selfDel = await reqJson(`${apiBase}/bank/agents/${bankUserId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${bankToken}` }
    });
    assert.equal(selfDel.status, 400);

    const delAg2 = await reqJson(`${apiBase}/bank/agents/${addAg.json?.data?.agent?.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${bankToken}` }
    });
    assert.equal(delAg2.status, 200);

    const rotPwd = await reqJson(`${apiBase}/bank/security/change-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bankToken}` },
      body: JSON.stringify({ currentPassword: oldBankPwd, newPassword: newBankPwd })
    });
    assert.equal(rotPwd.status, 200);

    const reLogin = await reqJson(`${apiBase}/auth/bank/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: bankEmail, password: newBankPwd })
    });
    assert.equal(reLogin.status, 200);
    bankToken = reLogin.json?.data?.token as string;

    // 4. Revue pièce par pièce + streaming binaire exact
    const flagRes = await reqJson(`${apiBase}/bank/cases/${appId}/documents/${docId}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bankToken}` },
      body: JSON.stringify({ status: 'FLAGGED', note: 'Vérification complémentaire requise' })
    });
    assert.equal(flagRes.status, 200);

    const verifyDocRes = await reqJson(`${apiBase}/bank/cases/${appId}/documents/${docId}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bankToken}` },
      body: JSON.stringify({ status: 'VERIFIED' })
    });
    assert.equal(verifyDocRes.status, 200);

    const streamRes = await fetch(`${apiBase}/bank/cases/${appId}/documents/${docId}/file`, {
      headers: { Authorization: `Bearer ${bankToken}` }
    });
    assert.equal(streamRes.status, 200);
    assert.equal(Buffer.compare(Buffer.from(await streamRes.arrayBuffer()), realPdf), 0);

    // 5. Demande clarification -> SUSPENDED
    const clarifyRes = await reqJson(`${apiBase}/bank/cases/${appId}/clarify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bankToken}` },
      body: JSON.stringify({
        reason: 'Pièce complémentaire',
        message: 'Merci de confirmer la page 2 du relevé.',
        requiredDocuments: ['Relevé bancaire complet']
      })
    });
    assert.equal(clarifyRes.status, 200);
    assert.equal(clarifyRes.json?.data?.status, 'SUSPENDED');

    // 6. Validation BCL + scan tamponné + analytics + verrou post-COMPLETED
    const valRes = await reqJson(`${apiBase}/bank/cases/${appId}/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bankToken}` },
      body: JSON.stringify({
        localBalance: 22500000,
        rate: 450,
        currency: 'XAF',
        signatoryName: 'Directeur Conformité SDLC',
        signatoryTitle: 'Directeur',
        city: 'Douala'
      })
    });
    assert.equal(valRes.status, 200);
    assert.equal(valRes.json?.data?.status, 'BANK_VERIFIED');
    assert.ok(valRes.json?.data?.bclLetter?.bclHash?.startsWith('SHA256-'));

    const stampedPdf = Buffer.from(`%PDF-1.4\n% STAMPED BCL SDLC ${tag}\n%%EOF\n`, 'utf8');
    const bclFd = new FormData();
    bclFd.append('bclFile', new Blob([stampedPdf], { type: 'application/pdf' }), 'bcl-sdlc.pdf');
    const bclUp = await reqJson(`${apiBase}/bank/cases/${appId}/bcl-document`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${bankToken}` },
      body: bclFd
    });
    assert.equal(bclUp.status, 200);

    const updatedApp = await prisma.candidateApplication.findUnique({ where: { id: appId } });
    const stampedKey = (updatedApp?.bclData as any)?.stampedStorageKey;
    if (stampedKey) filesToDelete.push(path.resolve(config.uploadDir, stampedKey));

    const bclStream = await fetch(`${apiBase}/bank/cases/${appId}/bcl-document/file`, {
      headers: { Authorization: `Bearer ${bankToken}` }
    });
    assert.equal(bclStream.status, 200);
    assert.equal(Buffer.compare(Buffer.from(await bclStream.arrayBuffer()), stampedPdf), 0);

    const analyticsRes = await reqJson(`${apiBase}/bank/analytics`, {
      headers: { Authorization: `Bearer ${bankToken}` }
    });
    assert.equal(analyticsRes.status, 200);
    assert.ok(analyticsRes.json?.data?.verifiedCases >= 1);

    await prisma.candidateApplication.update({ where: { id: appId }, data: { status: 'COMPLETED' } });
    const lockedRes = await reqJson(`${apiBase}/bank/cases/${appId}/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bankToken}` },
      body: JSON.stringify({ localBalance: 1000000, rate: 450, currency: 'XAF' })
    });
    assert.equal(lockedRes.status, 400);
  });
});
