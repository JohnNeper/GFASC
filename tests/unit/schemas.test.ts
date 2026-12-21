import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  registerCandidateSchema,
  loginSchema,
  adminLoginSchema,
  registerBankSchema
} from '../../src/modules/auth/auth.schemas.js';
import { submitApplicationSchema } from '../../src/modules/candidate/candidate.schemas.js';
import {
  transmitCaseSchema,
  submitInvestigationReportSchema
} from '../../src/modules/recovery/recovery.schemas.js';

describe('Unit — Schémas Zod de validation des entrées', () => {
  it('valide registerCandidateSchema, loginSchema et adminLoginSchema', () => {
    const okCand = registerCandidateSchema.safeParse({
      email: 'alice@example.com',
      password: 'Password123',
      firstName: 'Alice',
      lastName: 'Mbarga',
      dateOfBirth: '2000-03-12'
    });
    assert.equal(okCand.success, true);

    const badCand = registerCandidateSchema.safeParse({
      email: 'not-an-email',
      password: '123',
      firstName: 'A',
      lastName: 'M',
      dateOfBirth: ''
    });
    assert.equal(badCand.success, false);

    assert.equal(loginSchema.safeParse({ email: 'u@test.com', password: 'secret' }).success, true);
    assert.equal(
      adminLoginSchema.safeParse({ email: 'admin@gfasc.ca', password: 'pw', accessKey: '123' }).success,
      false
    );
    assert.equal(
      adminLoginSchema.safeParse({ email: 'admin@gfasc.ca', password: 'pw', accessKey: 'GFASC-KEY-9876' }).success,
      true
    );
  });

  it('parse correctement currencies et accountTypes (JSON array ou CSV) sur registerBankSchema', () => {
    const parsedJson = registerBankSchema.parse({
      name: 'Banque Atlantique Test',
      country: 'CM',
      swiftCode: 'BATLCMCX',
      licenseNumber: 'AGR-0092',
      email: 'bank@atlantique.cm',
      password: 'StrongPassword1!',
      contactName: 'Jean Compliance',
      currencies: '["XAF","CAD","EUR"]',
      accountTypes: 'Épargne, Courant'
    });

    assert.deepEqual(parsedJson.currencies, ['XAF', 'CAD', 'EUR']);
    assert.deepEqual(parsedJson.accountTypes, ['Épargne', 'Courant']);
  });

  it('exige le garant uniquement lorsque holder === SPONSOR dans submitApplicationSchema', () => {
    const baseSelf = {
      holder: 'SELF' as const,
      applicationType: 'Permis d’études',
      school: 'Université Laval',
      applicant: {
        lastName: 'Kamga',
        firstName: 'Marc',
        dateOfBirth: '2001-01-15',
        passportNumber: 'CM123456'
      },
      bankName: 'Banque Atlantique',
      accountNumber: '1002345678',
      fundSource: 'Épargne personnelle'
    };

    assert.equal(submitApplicationSchema.safeParse(baseSelf).success, true);

    const missingSponsor = submitApplicationSchema.safeParse({ ...baseSelf, holder: 'SPONSOR' });
    assert.equal(missingSponsor.success, false);

    const withSponsor = submitApplicationSchema.safeParse({
      ...baseSelf,
      holder: 'SPONSOR',
      sponsor: {
        lastName: 'Kamga',
        firstName: 'Paul',
        relation: 'Père',
        email: 'paul.kamga@example.com',
        address: 'Douala, Cameroun'
      }
    });
    assert.equal(withSponsor.success, true);
  });

  it('valide les schémas recouvrement et dépistage (montants et scores)', () => {
    assert.equal(
      transmitCaseSchema.safeParse({
        debtorName: 'Debiteur Test',
        debtorNationalId: 'CIN-8844',
        debtorAccountNumber: 'ACCT-9911',
        lastKnownAddress: 'Yaoundé',
        principalAmount: 2500000
      }).success,
      true
    );

    assert.equal(
      transmitCaseSchema.safeParse({
        debtorName: 'Debiteur Test',
        debtorNationalId: 'CIN-8844',
        debtorAccountNumber: 'ACCT-9911',
        lastKnownAddress: 'Yaoundé',
        principalAmount: -100
      }).success,
      false
    );

    assert.equal(
      submitInvestigationReportSchema.safeParse({
        confidenceScore: 88,
        reportSummary: 'Débiteur localisé à Montréal avec emploi vérifié.'
      }).success,
      true
    );
  });
});
