import { randomBytes } from 'node:crypto';

const jwt = randomBytes(48).toString('base64url');
const data = randomBytes(32).toString('base64url');
const lookup = randomBytes(32).toString('base64url');

console.log(`JWT_SECRET=${jwt}`);
console.log(`DATA_ENCRYPTION_KEY=${data}`);
console.log(`LOOKUP_HMAC_KEY=${lookup}`);
