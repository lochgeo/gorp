#!/usr/bin/env node
// Regenerates vectors.json using jose (the independent JavaScript JOSE stack).
// Key pairs are generated fresh for every run and discarded; only public JWKs
// and signed tokens are written to vectors.json.
import { createRequire } from 'node:module';
import { writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { exportJWK, generateKeyPair, SignJWT } from 'jose';

const require = createRequire(import.meta.url);
const joseVersion = require('jose/package.json').version;

const ALGORITHMS = [
  'PS256',
  'PS384',
  'RS256',
  'ES256',
  'ES384',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
  'EdDSA',
];

const ISSUER = 'https://interop.issuer.example';
const AUDIENCE = 'interop-api';
const IAT = Math.floor(Date.parse('2026-12-19T08:00:00Z') / 1000);
const NBF = IAT - 60;
const EXP = Math.floor(Date.parse('2100-01-01T00:00:00Z') / 1000);

const FAMILY_VECTORS = [
  { family: 'RSA', representative: 'PS256', mismatchedKidAlgorithm: 'RS256' },
  { family: 'ECDSA', representative: 'ES256', mismatchedKidAlgorithm: 'ES384' },
  { family: 'ML-DSA', representative: 'ML-DSA-44', mismatchedKidAlgorithm: 'ML-DSA-65' },
  { family: 'EdDSA', representative: 'EdDSA', mismatchedKidAlgorithm: 'PS256' },
];

async function signToken(alg, privateKey, kid, subject) {
  return new SignJWT({
    iss: ISSUER,
    sub: subject,
    aud: AUDIENCE,
    exp: EXP,
    nbf: NBF,
    iat: IAT,
    scope: 'read interop',
    client_id: 'interop-client',
  })
    .setProtectedHeader({ alg, kid, typ: 'JWT' })
    .sign(privateKey);
}

const keys = {};
const jwkSet = { keys: [] };

for (const alg of ALGORITHMS) {
  const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
  const kid = `interop-${alg}`;
  const jwk = await exportJWK(publicKey);
  jwk.kid = kid;
  jwk.use = 'sig';
  jwk.alg = alg;
  keys[alg] = { kid, privateKey };
  jwkSet.keys.push(jwk);
}

const vectors = [];
for (const alg of ALGORITHMS) {
  const { kid, privateKey } = keys[alg];
  const subject = `interop-${alg}`;
  vectors.push({
    algorithm: alg,
    kid,
    token: await signToken(alg, privateKey, kid, subject),
    expected: {
      subject,
      issuer: ISSUER,
      audience: AUDIENCE,
      scopes: ['read', 'interop'],
      client_id: 'interop-client',
      token_expiry: '2100-01-01T00:00:00Z',
    },
  });
}

const negativeVectors = [];
for (const { family, representative, mismatchedKidAlgorithm } of FAMILY_VECTORS) {
  const { privateKey } = keys[representative];
  const slug = family.toLowerCase().replaceAll('-', '_');
  negativeVectors.push({
    name: `${slug}_wrong_kid`,
    family,
    description: `${representative} token signed by jose with a kid absent from the JWKS`,
    token: await signToken(representative, privateKey, 'missing-kid', `interop-negative-${slug}-wrong-kid`),
    expected_reason: 'unknown_kid',
  });
  const mismatchedKid = keys[mismatchedKidAlgorithm].kid;
  negativeVectors.push({
    name: `${slug}_alg_key_mismatch`,
    family,
    description: `${representative} token referencing another algorithm's kid (${mismatchedKid})`,
    token: await signToken(
      representative,
      privateKey,
      mismatchedKid,
      `interop-negative-${slug}-alg-key-mismatch`,
    ),
    expected_reason: 'key_algorithm_mismatch',
  });
}

const fixture = {
  schema: 1,
  generated_by: {
    implementation: 'jose (JavaScript)',
    package: 'jose',
    version: joseVersion,
    node: process.version,
    generator: 'internal/auth/testdata/interop/generate.mjs',
  },
  issuer: ISSUER,
  audience: AUDIENCE,
  jwks: jwkSet,
  vectors,
  negative_vectors: negativeVectors,
};

const outputPath = join(dirname(fileURLToPath(import.meta.url)), 'vectors.json');
await writeFile(outputPath, `${JSON.stringify(fixture, null, 2)}\n`, 'utf8');
console.log(`wrote ${outputPath} (${vectors.length} valid, ${negativeVectors.length} negative vectors)`);
