import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import { AddressInfo } from 'node:net';
import { createApp, resetRateLimitStore } from '../../src/app.js';
import { prisma } from '../../src/lib/prisma.js';
import { config } from '../../src/config/env.js';
import { clearAdminLockouts } from '../../src/modules/auth/auth.service.js';
import { BankStatus } from '@prisma/client';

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

describe('Integration — Portail Souverain Autorités (3FA, Accréditation & Politique de Souveraineté des Données)', () => {
  const tag = `auth_${Date.now().toString(36)}_${crypto.randomInt(100, 999)}`;
  const authorityEmail = `${tag}.consul@ircc-canada.test`;
  const authorityPass = 'ConsulSovereign#2026!';
  const badgeNumber = `DIP-${tag.toUpperCase()}`;

  const candEmail = `${tag}.cand@applicant.test`;
  const candPass = 'CandSov#2026!';
  const passportNumber = `CM99887766`;

  let server: http.Server;
  let apiBase = '';
  let adminToken = '';
  let authorityProfileId = '';
  let sovereignAccessKey = '';
  let authorityToken = '';
  let bankId = '';
  let caseId = '';
  let caseRef = '';
  let docId = '';

  before(async () => {
    resetRateLimitStore();
    clearAdminLockouts();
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

    // 2. Create a Bank + Candidate + Application + Certified Balance + Real PDF Doc
    const bank = await prisma.bankInstitution.create({
      data: {
        code: `BNK_${tag.toUpperCase()}`,
        name: `Banque Test Souveraineté ${tag}`,
        country: 'CM',
        swiftCode: `SV${crypto.randomInt(100000, 999999)}CM`,
        status: BankStatus.ACTIVE
      }
    });
    bankId = bank.id;

    const candReg = await reqJson(`${apiBase}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: candEmail,
        password: candPass,
        firstName: 'Kofi',
        lastName: 'Mensah',
        dateOfBirth: '1997-06-21',
        nationality: 'CM',
        residence: 'CM'
      })
    });
    assert.equal(candReg.status, 201);
    const candToken = candReg.json.data.token;

    const appRes = await reqJson(`${apiBase}/applications`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${candToken}` },
      body: JSON.stringify({
        applicationType: 'STUDY',
        holder: 'SPONSOR',
        sponsorFirstName: 'Jean',
        sponsorLastName: 'Mensah',
        sponsorRelation: 'Père',
        bankId,
        bankName: bank.name,
        accountNumber: '10002-00099-12345678901-88',
        currency: 'XAF',
        fundSource: 'Revenus d’entreprise familiale',
        school: 'Polytechnique Montréal',
        applicantFirstName: 'Kofi',
        applicantLastName: 'Mensah',
        applicantPassportNumber: passportNumber
      })
    });
    assert.equal(appRes.status, 201);
    caseId = appRes.json.data.id;

    const updatedApp = await prisma.candidateApplication.update({
      where: { id: caseId },
      data: {
        status: 'COMPLETED',
        applicantPassportNumber: passportNumber,
        holder: 'SPONSOR',
        sponsorFirstName: 'Jean',
        sponsorLastName: 'Mensah',
        sponsorRelation: 'Père',
        cadBalance: 24500,
        localBalance: 10800000,
        exchangeRate: 440.8,
        certificateRef: `RVD-2026-${crypto.randomInt(10000, 99999)}`,
        certificateHash: 'SHA256-TESTSEAL123456',
        certificateStatus: 'VALID',
        certificateIssuedAt: new Date(),
        bclData: {
          bclRef: 'BCL-TEST-2026',
          bclHash: 'SHA256-BCLHASH9999',
          bankName: bank.name,
          signatoryName: 'Directeur Conformité',
          signatoryTitle: 'Compliance Officer'
        }
      }
    });
    caseRef = updatedApp.reference;

    const fd = new FormData();
    fd.append('category', 'BANK_STATEMENT_6M');
    fd.append('file', new Blob(['%PDF-1.4\n1 0 obj << >> endobj\n%%EOF\n'], { type: 'application/pdf' }), 'releve.pdf');
    const docRes = await reqJson(`${apiBase}/documents`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${candToken}` },
      body: fd
    });
    assert.equal(docRes.status, 201);
    docId = docRes.json.data.id;
  });

  after(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()));
    try {
      await prisma.auditLog.deleteMany({
        where: { OR: [{ actorEmail: authorityEmail }, { entityId: caseRef }] }
      });
      await prisma.notification.deleteMany({ where: { title: { contains: tag } } });
      if (authorityProfileId) {
        await prisma.authorityProfile.deleteMany({ where: { id: authorityProfileId } });
      }
      await prisma.user.deleteMany({ where: { email: authorityEmail } });
      if (caseId) {
        await prisma.candidateDocument.deleteMany({ where: { applicationId: caseId } });
        await prisma.candidateApplication.deleteMany({ where: { id: caseId } });
      }
      const candUser = await prisma.user.findUnique({ where: { email: candEmail } });
      if (candUser) {
        await prisma.candidateDocument.deleteMany({ where: { candidate: { userId: candUser.id } } });
        await prisma.candidateProfile.deleteMany({ where: { userId: candUser.id } });
        await prisma.notification.deleteMany({ where: { userId: candUser.id } });
        await prisma.user.delete({ where: { id: candUser.id } });
      }
      if (bankId) {
        await prisma.bankInstitution.deleteMany({ where: { id: bankId } });
      }
    } catch {
      // ignore cleanup failures
    }
    await prisma.$disconnect();
  });

  it('impose le statut PENDING à l’inscription, bloque le contournement /auth/login et exige la 3FA après validation Admin', async () => {
    // 1. Demande d'accréditation publique -> PENDING sans token
    const reg = await reqJson(`${apiBase}/auth/authority/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        authorityName: `Consulat Général du Canada ${tag}`,
        authorityType: 'CONSULATE',
        country: 'CA',
        department: 'Section Visas',
        badgeNumber,
        officerName: 'Marc-Antoine Tremblay',
        email: authorityEmail,
        password: authorityPass
      })
    });
    assert.equal(reg.status, 201);
    assert.equal(reg.json.data.pendingApproval, true);
    assert.equal(reg.json.data.status, 'PENDING');
    authorityProfileId = reg.json.data.authority.id;

    // 2. Impossible de se connecter via /auth/login générique
    const genericAttempt = await reqJson(`${apiBase}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: authorityEmail, password: authorityPass })
    });
    assert.equal(genericAttempt.status, 403);
    assert.equal(genericAttempt.json.code, 'AUTHORITY_PORTAL_REQUIRED');

    // 3. Impossible de se connecter en 3FA tant que PENDING
    const pendingAttempt = await reqJson(`${apiBase}/auth/authority/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: authorityEmail,
        password: authorityPass,
        badgeNumber,
        accessKey: 'GFASC-GOV-0000-0000-000'
      })
    });
    assert.equal(pendingAttempt.status, 403);
    assert.equal(pendingAttempt.json.code, 'AUTHORITY_PENDING');

    // 4. L'Admin GFASC valide l'accréditation et obtient la Clé Souveraine unique
    const approve = await reqJson(`${apiBase}/admin/authorities/${authorityProfileId}/review`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ status: 'ACTIVE', clearanceLevel: 'LEVEL_2_CONSULAR_VISA' })
    });
    assert.equal(approve.status, 200);
    sovereignAccessKey = approve.json.data.generatedAccessKey;
    assert.match(sovereignAccessKey, /^GFASC-GOV-/);

    // 5. Mauvaise clé souveraine refusée (401)
    const badKey = await reqJson(`${apiBase}/auth/authority/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: authorityEmail,
        password: authorityPass,
        badgeNumber,
        accessKey: 'GFASC-GOV-WRONG-KEY-000'
      })
    });
    assert.equal(badKey.status, 401);

    // 6. Authentification 3FA complète valide -> jeton AUTHORITY_VAULT
    const loginOk = await reqJson(`${apiBase}/auth/authority/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: authorityEmail,
        password: authorityPass,
        badgeNumber,
        accessKey: sovereignAccessKey
      })
    });
    assert.equal(loginOk.status, 200);
    assert.equal(loginOk.json.data.scope, 'AUTHORITY_VAULT');
    authorityToken = loginOk.json.data.token;
  });

  it('applique strictement la Matrice de Souveraineté des Données côté serveur (Niveau 2, Niveau 1, Territoire & Niveau 3)', async () => {
    // 1. Blocage contournement /api/v1/verifications
    const bypassVerif = await reqJson(`${apiBase}/verifications`, {
      headers: { Authorization: `Bearer ${authorityToken}` }
    });
    assert.equal(bypassVerif.status, 403);

    // 2. En Niveau 2 par défaut : répertoire désactivé (Need-to-Know)
    const dirRes = await reqJson(`${apiBase}/authority/cases`, {
      headers: { Authorization: `Bearer ${authorityToken}` }
    });
    assert.equal(dirRes.status, 200);
    assert.equal(dirRes.json.data.directoryAllowed, false);
    assert.equal(dirRes.json.data.cases.length, 0);

    // 3. Motif obligatoire vérifié
    const noReason = await reqJson(`${apiBase}/authority/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authorityToken}` },
      body: JSON.stringify({ reference: caseRef })
    });
    assert.equal(noReason.status, 400);
    assert.equal(noReason.json.code, 'INSPECTION_REASON_REQUIRED');

    // 4. Inspection Niveau 2 valide : solde CAD visible, passeport masqué, solde local & compte & garant = null
    const inspL2 = await reqJson(`${apiBase}/authority/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authorityToken}` },
      body: JSON.stringify({ reference: caseRef, reason: 'Instruction Visa #IRCC-2026-991' })
    });
    assert.equal(inspL2.status, 200);
    const rec2 = inspL2.json.data.record;
    assert.equal(rec2.candidate.firstName, 'Kofi');
    assert.equal(rec2.candidate.passportNumber, '••••7766');
    assert.equal(rec2.financial.cadBalance, 24500);
    assert.equal(rec2.financial.localBalance, null);
    assert.equal(rec2.financial.accountNumberMasked, null);
    assert.equal(rec2.sponsor, null);
    assert.ok(rec2.bclSummary.bclRef === 'BCL-TEST-2026');

    // 5. Téléchargement pièce brute refusé (canDownloadDocuments = false)
    const docDenied = await fetch(`${apiBase}/authority/cases/${caseId}/documents/${docId}/file`, {
      headers: { Authorization: `Bearer ${authorityToken}` }
    });
    assert.equal(docDenied.status, 403);

    // 6. L'Admin bascule l'autorité en Niveau 1 (Authenticité RVD Uniquement) -> identité & solde CAD masqués !
    await reqJson(`${apiBase}/admin/authorities/${authorityProfileId}/policy`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ clearanceLevel: 'LEVEL_1_AUTHENTICITY', applyPreset: true })
    });
    const inspL1 = await reqJson(`${apiBase}/authority/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authorityToken}` },
      body: JSON.stringify({ reference: caseRef, reason: 'Contrôle authenticité simple' })
    });
    assert.equal(inspL1.status, 200);
    assert.equal(inspL1.json.data.record.candidate.firstName, null);
    assert.equal(inspL1.json.data.record.financial.cadBalance, null);
    assert.equal(inspL1.json.data.record.documents.length, 0);

    // 7. Restriction territoriale (uniquement FR) -> bloque un dossier CM (403)
    await reqJson(`${apiBase}/admin/authorities/${authorityProfileId}/policy`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ allowedCountries: ['FR'] })
    });
    const territoryDenied = await reqJson(`${apiBase}/authority/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authorityToken}` },
      body: JSON.stringify({ reference: caseRef, reason: 'Test territoire' })
    });
    assert.equal(territoryDenied.status, 403);
    assert.equal(territoryDenied.json.code, 'SOVEREIGNTY_TERRITORY_DENIED');

    // 8. L'Admin active Niveau 3 (Audit Gouvernemental) + territoire global -> accès complet + streaming PDF autorisé
    await reqJson(`${apiBase}/admin/authorities/${authorityProfileId}/policy`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({
        clearanceLevel: 'LEVEL_3_SOVEREIGN_AUDIT',
        applyPreset: true,
        allowedCountries: ['*']
      })
    });
    const inspL3 = await reqJson(`${apiBase}/authority/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authorityToken}` },
      body: JSON.stringify({ reference: caseRef, reason: 'Audit gouvernemental approfondi' })
    });
    assert.equal(inspL3.status, 200);
    assert.equal(inspL3.json.data.record.candidate.passportNumber, passportNumber);
    assert.equal(inspL3.json.data.record.financial.localBalance, 10800000);
    assert.equal(inspL3.json.data.record.sponsor.relation, 'Père');

    const docAllowed = await fetch(`${apiBase}/authority/cases/${caseId}/documents/${docId}/file`, {
      headers: { Authorization: `Bearer ${authorityToken}` }
    });
    assert.equal(docAllowed.status, 200);
  });
});
