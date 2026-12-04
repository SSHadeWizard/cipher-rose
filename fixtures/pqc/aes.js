import { createCipheriv } from 'node:crypto';
export const makeCipher = (key, iv) => createCipheriv('aes-128-gcm', key, iv);
