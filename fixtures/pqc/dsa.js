import { generateKeyPairSync } from 'node:crypto';
generateKeyPairSync('dsa', { modulusLength: 2048 });
