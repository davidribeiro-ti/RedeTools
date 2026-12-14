import { generateKeyPairSync, randomBytes } from 'node:crypto';
import type { WireGuardKeyBundle } from '../../shared/types.js';

/**
 * Gera um par de chaves Curve25519 (X25519) no formato raw 32 bytes Base64
 * 100% compatível com WireGuard oficial (wg genkey / wg pubkey) e MikroTik RouterOS v7.
 */
function generateWireGuardKeyPair(): { privateKey: string; publicKey: string } {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  // PKCS8 DER para X25519 termina com os 32 bytes brutos da chave privada
  const privDer = privateKey.export({ format: 'der', type: 'pkcs8' });
  // SPKI DER para X25519 termina com os 32 bytes brutos da chave pública
  const pubDer = publicKey.export({ format: 'der', type: 'spki' });

  const rawPriv = privDer.subarray(privDer.length - 32);
  const rawPub = pubDer.subarray(pubDer.length - 32);

  return {
    privateKey: rawPriv.toString('base64'),
    publicKey: rawPub.toString('base64'),
  };
}

export function generateWireGuardBundle(): WireGuardKeyBundle {
  const server = generateWireGuardKeyPair();
  const client = generateWireGuardKeyPair();
  const presharedKey = randomBytes(32).toString('base64');

  return {
    serverPrivateKey: server.privateKey,
    serverPublicKey: server.publicKey,
    clientPrivateKey: client.privateKey,
    clientPublicKey: client.publicKey,
    presharedKey,
  };
}
