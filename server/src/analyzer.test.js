import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeInput } from './analyzer.js';

test('detects phishing-style message', async () => {
  const r = await analyzeInput({ inputType: 'message', text: 'URGENT! Your account will be suspended. Verify your password and OTP now at http://paypal-secure-login.xyz.verify-account.top/login' });
  assert.ok(r.riskScore >= 50, `expected high score, got ${r.riskScore}`);
  assert.ok(r.findings.some(f => /credential/i.test(f.title)));
  assert.ok(r.findings.some(f => /urgency/i.test(f.title)));
});

test('low risk for benign message', async () => {
  const r = await analyzeInput({ inputType: 'message', text: 'Hey, are we still meeting for lunch tomorrow at 1pm?' });
  assert.ok(r.riskScore < 25, `expected low score, got ${r.riskScore}`);
  assert.equal(r.riskLevel, 'Low Risk');
});

test('detects suspicious URL lookalike', async () => {
  const r = await analyzeInput({ inputType: 'url', url: 'http://paypa1.com/login/verify' });
  assert.ok(r.riskScore >= 25, `expected elevated score, got ${r.riskScore}`);
  assert.ok(r.findings.some(f => /lookalike|impersonation|brand/i.test(f.title)));
});

test('handles malformed URL', async () => {
  const r = await analyzeInput({ inputType: 'url', url: 'ht!tp://%%%' });
  assert.ok(r.riskScore >= 10);
  assert.ok(r.findings.some(f => /malformed/i.test(f.title)));
});

test('detects risky offer', async () => {
  const r = await analyzeInput({ inputType: 'offer', text: 'Guaranteed 500% profit in 7 days! Risk-free crypto investment. Send Bitcoin now to activate your account. Limited spots!' });
  assert.ok(r.riskScore >= 50, `expected high score, got ${r.riskScore}`);
});

test('screenshot extracted text analysis works', async () => {
  const r = await analyzeInput({ inputType: 'screenshot', extractedText: 'Congratulations! You won a free iPhone. Click http://bit.ly.claim-prize.xyz to claim now. Enter your password to confirm.' });
  assert.ok(r.riskScore >= 25);
});

test('rejects empty url', async () => {
  await assert.rejects(() => analyzeInput({ inputType: 'url', url: '' }));
});
