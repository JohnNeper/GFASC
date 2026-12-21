import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mapDbApplicationToCase } from '../../src/modules/verification/case-mapper.js';

describe('Unit — Case Mapper (mapDbApplicationToCase)', () => {
  it('déduplique les documents, calcule les statuts VERIFIED/FLAGGED/PENDING et dérive le suffixe passeport', () => {
    const now = new Date('2026-11-20T10:00:00.000Z');
    const sharedDoc = {
      id: 'doc-1',
      fileName: 'releve-6-mois.pdf',
      fileSize: 20480,
      mimeType: 'application/pdf',
      type: 'BANK_STATEMENT',
      fileUrl: '/uploads/doc-1.pdf',
      isVerified: true,
      uploadedAt: now,
      checksumSha256: 'abc123',
      ocrData: {
        bankReview: { status: 'VERIFIED', note: 'Solde conforme' }
      }
    };

    const flaggedDoc = {
      id: 'doc-2',
      fileName: 'passeport.pdf',
      fileSize: 10240,
      mimeType: 'application/pdf',
      type: 'PASSPORT_SCAN',
      fileUrl: '/uploads/doc-2.pdf',
      isVerified: false,
      uploadedAt: now,
      checksumSha256: 'def456',
      ocrData: {
        bankReview: { status: 'FLAGGED', note: 'Page illisible' }
      }
    };

    const pendingDoc = {
      id: 'doc-3',
      fileName: 'attestation.pdf',
      fileSize: 8000,
      mimeType: 'application/pdf',
      type: 'BALANCE_CERT',
      fileUrl: '/uploads/doc-3.pdf',
      isVerified: false,
      uploadedAt: now,
      checksumSha256: 'ghi789',
      ocrData: null
    };

    const mapped = mapDbApplicationToCase({
      id: 'app-1',
      reference: 'APP-2026-12345',
      candidateId: 'cand-1',
      holder: 'SELF',
      applicantFirstName: 'Nadia',
      applicantLastName: 'Tchinda',
      applicantDateOfBirth: new Date('2001-06-18'),
      applicantPassportNumber: 'cm9988a7b2',
      applicationType: 'Permis d’études',
      school: 'HEC Montréal',
      bankId: 'bank-1',
      bankName: 'Banque Atlantique',
      accountNumber: '****4421',
      fundSource: 'Épargne',
      status: 'WAITING_BANK',
      submittedAt: now,
      cadBalance: '25400.50',
      localBalance: '11250000',
      currency: null,
      exchangeRate: '0.00225',
      mandateSigned: true,
      mandateSignedAt: now,
      mandateSignature: 'Nadia Tchinda',
      mandateHash: 'hash-m-1',
      paymentStatus: 'PAID',
      paymentAmount: '350',
      paymentCurrency: 'CAD',
      bclData: { bclRef: 'BCL-2026-001', bclHash: 'sha256-bcl' },
      bank: { id: 'bank-1', name: 'Banque Atlantique Cameroun' },
      candidate: {
        id: 'cand-1',
        reference: 'CAN-2026-11111',
        nationality: 'CM',
        residenceCountry: 'CM',
        phone: '+237600000000',
        user: { email: 'nadia@example.com' },
        documents: [sharedDoc, pendingDoc]
      },
      documents: [sharedDoc, flaggedDoc]
    });

    assert.equal(mapped.candidate.email, 'nadia@example.com');
    assert.equal(mapped.candidate.passportSuffix, 'A7B2');
    assert.equal(mapped.currency, 'XAF');
    assert.equal(mapped.cadBalance, 25400.5);
    assert.equal(mapped.payment.status, 'SUCCESS');
    assert.equal(mapped.bclLetter?.bclHash, 'sha256-bcl');
    assert.equal(mapped.documents.length, 3);

    const byId = Object.fromEntries(mapped.documents.map((d: any) => [d.id, d]));
    assert.equal(byId['doc-1'].status, 'VALIDATED');
    assert.equal(byId['doc-2'].status, 'REJECTED');
    assert.equal(byId['doc-3'].status, 'PENDING');
  });
});
