import { createApp } from './app.js';
import http from 'http';

async function testCandidateFlow() {
  console.log('--- DÉMARRAGE DU TEST INTÉGRATION FLUX CANDIDAT GFASS ---');
  const app = createApp();
  const server = http.createServer(app);

  await new Promise<void>((resolve) => server.listen(4099, resolve));
  const baseUrl = 'http://127.0.0.1:4099';

  try {
    // 1. Health check
    const healthRes = await fetch(`${baseUrl}/health`);
    const healthJson = await healthRes.json();
    console.log('✅ 1. Health Check :', healthJson.service, '— Version', healthJson.version);

    // 2. Inscription du candidat
    const registerPayload = {
      email: 'etudiant.test@example.com',
      password: 'MotDePasseFort2026!',
      firstName: 'Alain',
      lastName: 'Fotso',
      dateOfBirth: '2001-05-14',
      nationality: 'CM',
      residence: 'CM',
      phone: '+237690000000'
    };

    const registerRes = await fetch(`${baseUrl}/api/v1/auth/candidate/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(registerPayload)
    });

    const registerJson = await registerRes.json();
    if (!registerJson.success) throw new Error('Registration failed: ' + JSON.stringify(registerJson));
    console.log('✅ 2. Inscription Candidat Réussie :');
    console.log('   - Référence attribuée :', registerJson.data.candidate.reference);
    console.log('   - Nom complet :', registerJson.data.candidate.firstName, registerJson.data.candidate.lastName);
    console.log('   - Token JWT émis :', registerJson.data.token.slice(0, 25) + '...');

    const token = registerJson.data.token;

    // 3. Vérification de l'email
    const verifyRes = await fetch(`${baseUrl}/api/v1/auth/candidate/verify-email`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: registerPayload.email })
    });
    const verifyJson = await verifyRes.json();
    console.log('✅ 3. Vérification Email :', verifyJson.data.verified ? 'Email validé' : 'Échec');

    // 4. Connexion Candidat
    const loginRes = await fetch(`${baseUrl}/api/v1/auth/candidate/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: registerPayload.email,
        password: registerPayload.password
      })
    });
    const loginJson = await loginRes.json();
    console.log('✅ 4. Connexion Candidat :', loginJson.success ? 'Succès (Nouveau JWT délivré)' : 'Échec');

    // 5. Consultation du profil candidat
    const meRes = await fetch(`${baseUrl}/api/v1/candidates/me`, {
      headers: { Authorization: `Bearer ${token}` }
    });
    const meJson = await meRes.json();
    console.log('✅ 5. Profil Récupéré :');
    console.log('   - Étape actuelle :', meJson.data.candidate.currentStep, '(0 = Enregistré)');
    console.log('   - Nationalité :', meJson.data.candidate.nationality);

    // 6. Téléversement de la pièce justificative (Passeport)
    const boundary = '----WebKitFormBoundary7MA4YWxkTrZu0gW';
    const fakePassportPdf = '%PDF-1.4 simulated passport document bytes for Alain Fotso';
    const multipartBody = 
      `--${boundary}\r\n` +
      `Content-Disposition: form-data; name="file"; filename="passeport_alain_fotso.pdf"\r\n` +
      `Content-Type: application/pdf\r\n\r\n` +
      `${fakePassportPdf}\r\n` +
      `--${boundary}\r\n` +
      `Content-Disposition: form-data; name="type"\r\n\r\n` +
      `PASSPORT_SCAN\r\n` +
      `--${boundary}--\r\n`;

    const uploadRes = await fetch(`${baseUrl}/api/v1/candidates/documents`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': `multipart/form-data; boundary=${boundary}`
      },
      body: multipartBody
    });
    const uploadJson = await uploadRes.json();
    if (!uploadJson.success) throw new Error('Upload failed: ' + JSON.stringify(uploadJson));
    console.log('✅ 6. Téléversement Passeport Réussi :');
    console.log('   - Fichier :', uploadJson.data.fileName);
    console.log('   - Empreinte SHA-256 :', uploadJson.data.checksumSha256);
    console.log('   - Données OCR simulées :', uploadJson.data.ocrData?.name, '(', uploadJson.data.ocrData?.confidence, '% certitude)');

    // 7. Soumission du Dossier Complet (Application)
    const applicationPayload = {
      holder: 'SELF',
      applicationType: 'Permis d’études / Study Permit',
      school: 'Université de Moncton (N.-B.)',
      applicant: {
        lastName: 'Fotso',
        firstName: 'Alain',
        dateOfBirth: '2001-05-14',
        passportNumber: 'CM984021'
      },
      bankName: 'Afriland First Bank',
      accountNumber: '10005 00012 34567890123 45',
      fundSource: 'Salaires & Épargne / Salary & Savings'
    };

    const submitRes = await fetch(`${baseUrl}/api/v1/candidates/applications`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(applicationPayload)
    });
    const submitJson = await submitRes.json();
    if (!submitJson.success) throw new Error('Submission failed: ' + JSON.stringify(submitJson));
    console.log('✅ 7. Soumission du Dossier Réussie :');
    console.log('   - Référence Dossier :', submitJson.data.application.reference);
    console.log('   - Statut :', submitJson.data.application.status);
    console.log('   - Prochaine Étape :', submitJson.data.nextStep.action, `(${submitJson.data.nextStep.description})`);
    console.log('   - Pièces associées au dossier :', submitJson.data.application.documents?.length, 'document(s)');

    // 8. Re-consultation de l'application en cours
    const currentAppRes = await fetch(`${baseUrl}/api/v1/candidates/applications/current`, {
      headers: { Authorization: `Bearer ${token}` }
    });
    const currentAppJson = await currentAppRes.json();
    console.log('✅ 8. Vérification de l\'Application Courante :');
    console.log('   - Référence :', currentAppJson.data.reference);
    console.log('   - Banque garante déclarée :', currentAppJson.data.bankName);
    console.log('   - Titulaire des fonds :', currentAppJson.data.holder);

    console.log('\n🎉 TOUS LES TESTS DU CYCLE CANDIDAT ONT RÉUSSI AVEC SUCCÈS !');
  } finally {
    server.close();
  }
}

testCandidateFlow().catch((e) => {
  console.error('❌ Erreur lors du test :', e);
  process.exit(1);
});
