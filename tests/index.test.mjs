// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import {
  buildEffectiveModel,
  buildFilteredDiff,
  canonicalizeReceiptCore,
  COMMENT_MARKER,
  countCriticalFindings,
  formatReviewComment,
  isIgnoredDiffPath,
  normalizeBaseUrl,
  upsertPrComment,
  verifyEd25519ReceiptOffline,
} from '../src/index.mjs';

test('ignores lockfiles, build outputs, minified assets, and binaries', () => {
  assert.equal(isIgnoredDiffPath('pnpm-lock.yaml'), true);
  assert.equal(isIgnoredDiffPath('packages/app/package-lock.json'), true);
  assert.equal(isIgnoredDiffPath('dist/index.js'), true);
  assert.equal(isIgnoredDiffPath('public/bundle.min.js'), true);
  assert.equal(isIgnoredDiffPath('assets/logo.png'), true);
  assert.equal(isIgnoredDiffPath('src/auth/verify.ts'), false);
});

test('appends :zdr cleanly without duplicating when zdrOnly is true', () => {
  assert.equal(buildEffectiveModel('wireseal/never-stop:redact', true), 'wireseal/never-stop:redact:zdr');
  assert.equal(buildEffectiveModel('wireseal/never-stop:zdr:redact', true), 'wireseal/never-stop:zdr:redact');
  assert.equal(buildEffectiveModel('wireseal/never-stop:redact', false), 'wireseal/never-stop:redact');
});

test('normalizes root-origin base URLs to /v1', () => {
  assert.equal(normalizeBaseUrl('https://api.wireseal.dev'), 'https://api.wireseal.dev/v1');
  assert.equal(normalizeBaseUrl('https://api.wireseal.dev/v1/'), 'https://api.wireseal.dev/v1');
});

test('filters and truncates PR diffs cleanly within max-diff-chars', () => {
  const { diffText, includedCount, skippedCount, truncated } = buildFilteredDiff(
    [
      { filename: 'pnpm-lock.yaml', patch: '+huge lockfile', additions: 500, deletions: 0 },
      { filename: 'src/a.ts', patch: '+const x = 1;', additions: 1, deletions: 0 },
      { filename: 'src/b.ts', patch: '+' + 'a'.repeat(5000), additions: 1, deletions: 0 },
    ],
    1500,
  );
  assert.equal(skippedCount, 1);
  assert.equal(includedCount, 2);
  assert.equal(truncated, true);
  assert.match(diffText, /src\/a\.ts/);
  assert.match(diffText, /\.\.\. \[truncated\]/);
});

test('verifies real Ed25519 receipt signature offline and rejects tampered receipts', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubJwk = { ...publicKey.export({ format: 'jwk' }), kid: 'wireseal-test-v1', use: 'sig', alg: 'EdDSA' };
  const payload = {
    version: '1',
    receiptId: 'rcpt_test_12345',
    issuedAt: '2026-12-24T22:00:00.000Z',
    keyId: 'wireseal-test-v1',
    modelRequested: 'wireseal/never-stop:redact',
    modelServed: 'deepseek/deepseek-v4.1-flash-1214',
    upstreamProvider: 'groq',
  };
  const canonical = canonicalizeReceiptCore(payload);
  const sig = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('base64url');

  const receipt = { ...payload, signature: sig, merkleIndex: 42 };
  const jwks = { keys: [pubJwk] };

  const ok = verifyEd25519ReceiptOffline(receipt, jwks);
  assert.equal(ok.valid, true);

  const tampered = verifyEd25519ReceiptOffline({ ...receipt, modelServed: 'fake/model' }, jwks);
  assert.equal(tampered.valid, false);
  assert.equal(tampered.reason, 'signature_mismatch');
});

test('counts CRITICAL findings and formats comment with verification footer', () => {
  const review = [
    '- **[CRITICAL]** `src/auth.ts:42` — Missing timing-safe HMAC check.',
    '- **[MEDIUM]** `src/cache.ts:10` — Unbounded map growth.',
    '- [CRITICAL] `src/db.ts:88` — Unescaped SQL identifier.',
  ].join('\n');
  assert.equal(countCriticalFindings(review), 2);

  const comment = formatReviewComment({
    reviewBody: review,
    modelServed: 'deepseek/deepseek-v4.1-flash-1214',
    upstreamProvider: 'groq',
    receiptId: 'rcpt_abc123',
    receiptVerified: true,
    zdrEnforced: true,
    redactedCount: 1,
    filesReviewed: 3,
    filesSkipped: 1,
  });
  assert.ok(comment.includes(COMMENT_MARKER));
  assert.ok(comment.includes("https://github.com/arshiaxbt/wireseal"));
  assert.ok(comment.includes('https://wireseal.dev/verify?receipt=rcpt_abc123'));
  assert.ok(comment.includes('Ed25519 Verified'));
  assert.ok(comment.includes('`:zdr`'));
});

test('updates existing Wireseal PR comment in place instead of creating duplicates', async () => {
  const calls = [];
  const mockFetch = async (url, _token, method, body) => {
    calls.push({ url, method, body });
    if (method === 'GET') {
      return [{ id: 999, body: `${COMMENT_MARKER}\nold review` }];
    }
    return { id: 999 };
  };

  await upsertPrComment({
    apiRoot: 'https://api.github.com',
    owner: 'arshiaxbt',
    repo: 'demo',
    prNumber: 7,
    token: 'tok',
    body: `${COMMENT_MARKER}\nnew review`,
    fetchImpl: mockFetch,
  });

  assert.equal(calls.length, 2);
  assert.equal(calls[1].method, 'PATCH');
  assert.match(calls[1].url, /\/issues\/comments\/999$/);
});
