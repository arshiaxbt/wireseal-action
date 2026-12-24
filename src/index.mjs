// SPDX-License-Identifier: Apache-2.0
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

export const COMMENT_MARKER = '<!-- wireseal-pr-review -->';

const IGNORED_PATH_PATTERNS = [
  /(?:^|\/)(?:pnpm-lock\.yaml|package-lock\.json|yarn\.lock|bun\.lockb?|Cargo\.lock|poetry\.lock|uv\.lock|Gemfile\.lock|composer\.lock|go\.sum)$/,
  /(?:^|\/)(?:dist|build|coverage|\.next|\.open-next|node_modules|vendor)\//,
  /\.min\.(?:js|mjs|cjs|css)$/,
  /\.(?:png|jpe?g|gif|webp|ico|svg|pdf|zip|tar|gz|woff2?|ttf|eot|mp4|mp3|wav|wasm|pyc)$/i,
];

export function isIgnoredDiffPath(filename) {
  const normalized = String(filename ?? '').replace(/\\/g, '/');
  return IGNORED_PATH_PATTERNS.some((re) => re.test(normalized));
}

export function buildEffectiveModel(model, zdrOnly) {
  let clean = String(model ?? 'wireseal/never-stop:redact:compact').trim();
  if (!clean) clean = 'wireseal/never-stop:redact:compact';
  if (zdrOnly && !/(?:^|:)zdr(?::|$)/.test(clean)) {
    clean = `${clean}:zdr`;
  }
  return clean;
}

export function normalizeBaseUrl(raw) {
  const trimmed = String(raw ?? 'https://api.wireseal.dev/v1').trim().replace(/\/+$/, '');
  const parsed = new URL(trimmed);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('api-base-url must use https:// or http://');
  }
  if (!parsed.pathname || parsed.pathname === '/') {
    return `${parsed.origin}/v1`;
  }
  return trimmed;
}

export function buildFilteredDiff(files, maxChars = 28_000) {
  const included = [];
  const skipped = [];
  let remaining = Math.max(1000, Number(maxChars) || 28_000);
  let truncated = false;

  for (const file of files ?? []) {
    const filename = String(file?.filename ?? '');
    if (!filename || isIgnoredDiffPath(filename) || typeof file?.patch !== 'string' || !file.patch.trim()) {
      if (filename) skipped.push(filename);
      continue;
    }

    const header = `### File: ${filename} (${file.status ?? 'modified'}, +${file.additions ?? 0}/-${file.deletions ?? 0})\n\`\`\`diff\n`;
    const footer = '\n```\n\n';
    const fullBlock = `${header}${file.patch}${footer}`;

    if (fullBlock.length <= remaining) {
      included.push(fullBlock);
      remaining -= fullBlock.length;
    } else if (remaining > header.length + footer.length + 200) {
      const budget = remaining - header.length - footer.length - 30;
      included.push(`${header}${file.patch.slice(0, budget)}\n... [truncated]${footer}`);
      remaining = 0;
      truncated = true;
      break;
    } else {
      truncated = true;
      break;
    }
  }

  return {
    diffText: included.join(''),
    includedCount: included.length,
    skippedCount: skipped.length,
    truncated,
  };
}

export function canonicalizeValue(value) {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(canonicalizeValue);
  const sorted = {};
  for (const key of Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (value[key] !== undefined) {
      sorted[key] = canonicalizeValue(value[key]);
    }
  }
  return sorted;
}

export function canonicalizeReceiptCore(receipt) {
  const core = {};
  for (const [k, v] of Object.entries(receipt ?? {})) {
    if (k === 'signature' || k === 'merkleIndex' || k === 'merkleRoot' || v === undefined) continue;
    core[k] = v;
  }
  return JSON.stringify(canonicalizeValue(core));
}

function base64UrlToBuffer(b64url) {
  const padded = String(b64url)
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(String(b64url).length / 4) * 4, '=');
  return Buffer.from(padded, 'base64');
}

export function verifyEd25519ReceiptOffline(receipt, jwks) {
  if (!receipt || typeof receipt !== 'object' || typeof receipt.signature !== 'string') {
    return { valid: false, reason: 'missing_signature' };
  }
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const matchingKey = keys.find((k) => k?.kid === receipt.keyId && k?.kty === 'OKP' && k?.crv === 'Ed25519');
  if (!matchingKey) {
    return { valid: false, reason: `key_not_found:${receipt.keyId ?? 'unknown'}` };
  }
  try {
    const publicKey = crypto.createPublicKey({ key: matchingKey, format: 'jwk' });
    const canonical = canonicalizeReceiptCore(receipt);
    const sigBytes = base64UrlToBuffer(receipt.signature);
    const valid = crypto.verify(null, Buffer.from(canonical, 'utf8'), publicKey, sigBytes);
    return { valid: Boolean(valid), reason: valid ? 'ok' : 'signature_mismatch', keyId: matchingKey.kid };
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : 'verify_error' };
  }
}

export function countCriticalFindings(reviewMarkdown) {
  const matches = String(reviewMarkdown ?? '').match(/(?:^|\n)\s*(?:[-*]\s*)?(?:\*\*)?\[?CRITICAL\]?(?:\*\*)?\b/gi);
  return matches ? matches.length : 0;
}

export function formatReviewComment({
  reviewBody,
  modelServed,
  upstreamProvider,
  receiptId,
  receiptVerified,
  zdrEnforced,
  redactedCount,
  filesReviewed,
  filesSkipped,
  portalUrl = 'https://wireseal.dev',
}) {
  const safePortal = String(portalUrl).replace(/\/+$/, '');
  const verifyLink = receiptId
    ? `[\`${receiptId}\`](${safePortal}/verify?receipt=${encodeURIComponent(receiptId)})`
    : '`ephemeral`';
  const badge = receiptVerified ? 'Ed25519 Verified' : 'Receipt Issued';
  const metaParts = [
    `Model \`${modelServed || 'wireseal/never-stop'}\``,
    upstreamProvider ? `via \`${upstreamProvider}\`` : null,
    zdrEnforced ? '`:zdr`' : null,
    redactedCount > 0 ? `\`:redact\` (${redactedCount} scrubbed)` : null,
    `${filesReviewed} file${filesReviewed === 1 ? '' : 's'} reviewed${filesSkipped > 0 ? ` (${filesSkipped} skipped)` : ''}`,
  ].filter(Boolean);

  return [
    COMMENT_MARKER,
    '## Wireseal PR Review',
    '',
    String(reviewBody ?? '').trim(),
    '',
    '---',
    `Reviewed at **$0.00** via **[Wireseal](${safePortal})** ([GitHub](https://github.com/arshiaxbt/wireseal)) · ${metaParts.join(' · ')} · Receipt ${verifyLink} (${badge})`,
  ].join('\n');
}

function getInput(name, defaultValue = '') {
  const envKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const val = process.env[envKey];
  return val !== undefined && val !== '' ? val.trim() : defaultValue;
}

async function setOutput(name, value) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (!outPath) return;
  const safeVal = String(value ?? '').replace(/\r?\n/g, ' ');
  await fs.appendFile(outPath, `${name}=${safeVal}\n`, 'utf8');
}

async function writeStepSummary(markdown) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;
  await fs.appendFile(summaryPath, `${markdown}\n\n`, 'utf8');
}

async function githubApi(apiUrl, token, method = 'GET', body = undefined) {
  const res = await fetch(apiUrl, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'wireseal-action/1.0',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) {
    const errText = (await res.text()).slice(0, 400);
    const err = new Error(`GitHub API ${method} ${apiUrl} failed (HTTP ${res.status}): ${errText}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

async function fetchAllPrFiles(apiRoot, owner, repo, prNumber, token) {
  const allFiles = [];
  for (let page = 1; page <= 5; page++) {
    const chunk = await githubApi(
      `${apiRoot}/repos/${owner}/${repo}/pulls/${prNumber}/files?per_page=100&page=${page}`,
      token,
    );
    if (!Array.isArray(chunk) || chunk.length === 0) break;
    allFiles.push(...chunk);
    if (chunk.length < 100) break;
  }
  return allFiles;
}

export async function upsertPrComment({ apiRoot, owner, repo, prNumber, token, body, fetchImpl = githubApi }) {
  const comments = await fetchImpl(
    `${apiRoot}/repos/${owner}/${repo}/issues/${prNumber}/comments?per_page=100`,
    token,
    'GET',
  );
  const existing = Array.isArray(comments)
    ? comments.find((c) => typeof c?.body === 'string' && c.body.includes(COMMENT_MARKER))
    : null;

  if (existing?.id) {
    return fetchImpl(
      `${apiRoot}/repos/${owner}/${repo}/issues/comments/${existing.id}`,
      token,
      'PATCH',
      { body },
    );
  }
  return fetchImpl(
    `${apiRoot}/repos/${owner}/${repo}/issues/${prNumber}/comments`,
    token,
    'POST',
    { body },
  );
}

export async function runAction() {
  const apiKey = getInput('wireseal-api-key');
  if (!apiKey) {
    throw new Error('Missing required input "wireseal-api-key". Create a free key at https://wireseal.dev/keys.');
  }

  const githubToken = getInput('github-token', process.env.GITHUB_TOKEN || '');
  const modelInput = getInput('model', 'wireseal/never-stop:redact:compact');
  const zdrOnly = getInput('zdr-only', 'false').toLowerCase() === 'true';
  const maxDiffChars = Number(getInput('max-diff-chars', '28000')) || 28_000;
  const verifyReceiptFlag = getInput('verify-receipt', 'true').toLowerCase() !== 'false';
  const failOnCritical = getInput('fail-on-critical', 'false').toLowerCase() === 'true';
  const focus = getInput('focus', '');
  const baseUrl = normalizeBaseUrl(getInput('api-base-url', 'https://api.wireseal.dev/v1'));
  const apiOrigin = new URL(baseUrl).origin;

  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (!eventPath) {
    throw new Error('GITHUB_EVENT_PATH is not set. Run this action on pull_request events.');
  }
  const event = JSON.parse(await fs.readFile(eventPath, 'utf8'));
  const pr = event.pull_request;
  const repoFull = process.env.GITHUB_REPOSITORY || event.repository?.full_name || '';
  const [owner, repo] = repoFull.split('/');

  if (!pr?.number || !owner || !repo) {
    console.log('[wireseal-action] No pull_request payload detected — skipping cleanly.');
    return;
  }

  const ghApiRoot = (process.env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
  const prFiles = await fetchAllPrFiles(ghApiRoot, owner, repo, pr.number, githubToken);
  const { diffText, includedCount, skippedCount, truncated } = buildFilteredDiff(prFiles, maxDiffChars);

  if (!diffText.trim()) {
    console.log('[wireseal-action] No reviewable source diff (only lockfiles/assets changed) — skipping.');
    return;
  }

  const effectiveModel = buildEffectiveModel(modelInput, zdrOnly);
  const systemPrompt = [
    'You are a senior security and software engineer reviewing a GitHub Pull Request.',
    'Report only real bugs, security vulnerabilities, race conditions, broken edge cases, or serious performance issues.',
    'Prefix each finding with one severity tag on its own bullet line: `[CRITICAL]`, `[HIGH]`, `[MEDIUM]`, or `[NIT]`, followed by `path/to/file` and a crisp explanation + concrete fix.',
    'If the diff is clean with no significant defects, say "LGTM — no blocking issues found." in 1–2 concise sentences.',
    'Avoid filler, compliments, or restating the diff.',
    focus ? `Extra review focus requested by repository owner: ${focus}` : '',
  ]
    .filter(Boolean)
    .join('\n');

  const userPrompt = [
    `Pull Request #${pr.number}: ${String(pr.title ?? '').slice(0, 200)}`,
    truncated ? '(Note: diff was truncated to fit max-diff-chars.)' : '',
    '',
    diffText,
  ].join('\n');

  const headers = {
    Authorization: `Bearer ${apiKey}`,
    'Content-Type': 'application/json',
    'User-Agent': 'wireseal-action/1.0',
    ...(verifyReceiptFlag ? { 'X-Wireseal-Persist-Receipt': 'true' } : {}),
    ...(zdrOnly ? { 'X-Wireseal-Zdr-Only': 'true' } : {}),
  };

  const res = await fetch(`${baseUrl}/chat/completions`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model: effectiveModel,
      temperature: 0.1,
      max_tokens: 1400,
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt },
      ],
    }),
    signal: AbortSignal.timeout(90_000),
  });

  if (!res.ok) {
    const errBody = (await res.text()).slice(0, 500);
    throw new Error(`Wireseal gateway returned HTTP ${res.status}: ${errBody}`);
  }

  const completion = await res.json();
  const reviewBody = completion?.choices?.[0]?.message?.content?.trim();
  if (!reviewBody) {
    throw new Error('Wireseal returned an empty review completion.');
  }

  const receiptId = res.headers.get('x-wireseal-receipt-id') || '';
  const modelServed = res.headers.get('x-wireseal-model-served') || completion?.model || effectiveModel;
  const upstreamProvider = res.headers.get('x-wireseal-upstream-provider') || '';
  const zdrEnforced = res.headers.get('x-wireseal-zdr-enforced') === 'true';
  const redactedCount = Number(res.headers.get('x-wireseal-redacted-count') || '0') || 0;

  let receiptVerified = false;
  if (verifyReceiptFlag && receiptId) {
    try {
      const [rcptRes, jwksRes] = await Promise.all([
        fetch(`${apiOrigin}/v1/receipts/${encodeURIComponent(receiptId)}`, { signal: AbortSignal.timeout(10_000) }),
        fetch(`${apiOrigin}/v1/jwks`, { signal: AbortSignal.timeout(10_000) }),
      ]);
      if (rcptRes.ok && jwksRes.ok) {
        const rcptEnvelope = await rcptRes.json();
        const jwks = await jwksRes.json();
        const receiptObj = rcptEnvelope?.receipt ?? rcptEnvelope;
        const check = verifyEd25519ReceiptOffline(receiptObj, jwks);
        receiptVerified = check.valid;
        console.log(`[wireseal-action] Ed25519 receipt verification (${receiptId}): ${check.valid ? 'VALID' : check.reason}`);
      }
    } catch (err) {
      console.warn(`[wireseal-action] Receipt verification skipped: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const commentBody = formatReviewComment({
    reviewBody,
    modelServed,
    upstreamProvider,
    receiptId,
    receiptVerified,
    zdrEnforced,
    redactedCount,
    filesReviewed: includedCount,
    filesSkipped: skippedCount,
  });

  await writeStepSummary(commentBody);

  if (githubToken) {
    try {
      await upsertPrComment({
        apiRoot: ghApiRoot,
        owner,
        repo,
        prNumber: pr.number,
        token: githubToken,
        body: commentBody,
      });
      console.log(`[wireseal-action] Posted/updated review comment on ${owner}/${repo}#${pr.number}`);
    } catch (err) {
      // Fork PRs with read-only GITHUB_TOKEN return 403 — keep Job Summary green rather than failing unexpectedly
      if (err?.status === 403) {
        console.warn('[wireseal-action] Token lacks pull-requests:write permission (e.g. fork PR); wrote review to Job Summary.');
      } else {
        throw err;
      }
    }
  }

  const criticalCount = countCriticalFindings(reviewBody);
  await setOutput('receipt-id', receiptId);
  await setOutput('receipt-verified', String(receiptVerified));
  await setOutput('model-served', modelServed);
  await setOutput('upstream-provider', upstreamProvider);
  await setOutput('critical-count', String(criticalCount));

  if (failOnCritical && criticalCount > 0) {
    throw new Error(`Wireseal PR Review flagged ${criticalCount} CRITICAL finding(s).`);
  }
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isDirectRun) {
  runAction().catch((err) => {
    console.error(`::error::${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
