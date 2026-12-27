const PBKDF2_ITERATIONS = 150000;

function bufToHex(buf) {
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBuf(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  return bytes.buffer;
}

function b64urlEncode(input) {
  let bytes;
  if (input instanceof ArrayBuffer) bytes = new Uint8Array(input);
  else if (input instanceof Uint8Array) bytes = input;
  else bytes = new TextEncoder().encode(input);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecodeToString(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + pad;
  return atob(b64);
}

/** Hash a new password. Returns { hash, salt } as hex strings, stored separately in D1. */
export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return { hash: bufToHex(bits), salt: bufToHex(salt.buffer) };
}

/** Verify a password against a stored hash+salt. Constant-time compare on the hex strings. */
export async function verifyPassword(password, saltHex, expectedHashHex) {
  const salt = hexToBuf(saltHex);
  const keyMaterial = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  const got = bufToHex(bits);
  if (got.length !== expectedHashHex.length) return false;
  let diff = 0;
  for (let i = 0; i < got.length; i++) diff |= got.charCodeAt(i) ^ expectedHashHex.charCodeAt(i);
  return diff === 0;
}

async function hmacSha256(data, secret) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return b64urlEncode(sig);
}

const DEFAULT_TTL_SECONDS = 60 * 60 * 24 * 180; // 180 days — this is a permanent inbox, not a disposable one

/** Sign a long-lived JWT. Payload should just be { sub: userId, username }. */
export async function signToken(payload, secret, ttlSeconds = DEFAULT_TTL_SECONDS) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'HS256', typ: 'JWT' };
  const body = { ...payload, iat: now, exp: now + ttlSeconds };
  const encHeader = b64urlEncode(JSON.stringify(header));
  const encBody = b64urlEncode(JSON.stringify(body));
  const signingInput = `${encHeader}.${encBody}`;
  const sig = await hmacSha256(signingInput, secret);
  return `${signingInput}.${sig}`;
}

/** Verify a JWT and return its payload, or throw. */
export async function verifyToken(token, secret) {
  if (!token || typeof token !== 'string') throw new Error('Missing token');
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('Malformed token');
  const [encHeader, encBody, sig] = parts;
  const expectedSig = await hmacSha256(`${encHeader}.${encBody}`, secret);
  if (expectedSig !== sig) throw new Error('Bad signature');
  const payload = JSON.parse(b64urlDecodeToString(encBody));
  if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) throw new Error('Token expired');
  return payload;
}
