#!/usr/bin/env node
import { createInterface } from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { randomBytes, createCipheriv, createHmac } from 'node:crypto';
import { scrypt } from '@noble/hashes/scrypt';
import { bytesToHex } from '@noble/hashes/utils';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function generateBase32Secret(byteLength = 20) {
  const bytes = randomBytes(byteLength);
  let bits = 0;
  let value = 0;
  let result = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      result += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    result += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return result;
}

function encryptMfaSecret(secret, base64Key) {
  const key = Buffer.from(base64Key, 'base64');
  if (key.length !== 32) {
    throw new Error('MFA_ENCRYPTION_KEY must be a base64-encoded 32-byte key.');
  }
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64')}.${tag.toString('base64')}.${encrypted.toString('base64')}`;
}

function hashPasswordScrypt(password) {
  const salt = randomBytes(16);
  const N = 16384; // Workers CPU-safe memory-hard parameters
  const r = 8;
  const p = 1;
  const derived = scrypt(password, salt, { N, r, p, dkLen: 32 });
  return `scrypt$${N}$${r}$${p}$${bytesToHex(salt)}$${bytesToHex(derived)}`;
}

function sqlEscape(val) {
  return `'${String(val).replace(/'/g, "''")}'`;
}

async function main() {
  const rl = createInterface({ input, output });
  try {
    console.log('\n=== Cyber Security Analyst Vijay — One-Time Admin Provisioning ===\n');
    const username = (await rl.question('Admin Username (e.g., vijay_admin): ')).trim();
    const email = (await rl.question('Admin Email: ')).trim();
    const displayName = (await rl.question('Display Name (e.g., Vijay - Lead Analyst): ')).trim();
    const password = (await rl.question('Strong Password (min 14 chars): ')).trim();
    const mfaKey = (await rl.question('MFA_ENCRYPTION_KEY (base64 32-byte key): ')).trim();

    if (!username || !email || !displayName || password.length < 14) {
      throw new Error('Invalid input. Password must be at least 14 characters.');
    }

    const passwordHash = hashPasswordScrypt(password);
    const totpSecret = generateBase32Secret(20);
    const encryptedMfa = encryptMfaSecret(totpSecret, mfaKey);
    const otpauthUri = `otpauth://totp/VijayCyberAnalyst:${encodeURIComponent(email)}?secret=${totpSecret}&issuer=VijayCyberAnalyst&algorithm=SHA1&digits=6&period=30`;

    const sql = `INSERT INTO admin_users (username, email, display_name, password_hash, role_id, mfa_enabled, mfa_secret_encrypted) VALUES (${sqlEscape(username)}, ${sqlEscape(email)}, ${sqlEscape(displayName)}, ${sqlEscape(passwordHash)}, 1, 1, ${sqlEscape(encryptedMfa)});`;

    console.log('\n1) Add this TOTP secret to your Authenticator App (Google Authenticator / 1Password / Bitwarden):');
    console.log(`   Secret: ${totpSecret}`);
    console.log(`   URI:    ${otpauthUri}\n`);
    console.log('2) Execute this SQL securely via Wrangler (do NOT commit this output to Git):');
    console.log(`   npx wrangler d1 execute aadhaar_awareness_db --remote --command "${sql}"\n`);
  } finally {
    rl.close();
  }
}

main().catch((err) => {
  console.error('Error:', err.message);
  process.exit(1);
});
