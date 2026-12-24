/** Disposable localhost HTTPS certificate for C6 HTTP collection tests. */
import { mkdir, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { generate } from 'selfsigned'

/** Materialized HTTPS test certificate: served certificate/key plus the client trust anchor. */
export interface HttpTlsFixture {
  /** Certificate file for the HTTPS test server. */
  readonly certFile: string
  /** Private key file for the HTTPS test server. */
  readonly keyFile: string
  /** CA certificate file trusted by the HTTP client. */
  readonly caFile: string
  /** PEM certificate text. */
  readonly cert: string
  /** PEM private key text. */
  readonly key: string
}

const COMMON_NAME = 'localhost'
const SAN_DNS_NAMES = ['localhost', 'rebind.test']

let generated: { cert: string; key: string } | undefined

/** One self-signed localhost certificate per process; RSA key generation is the slow part. */
function tlsPems(): { cert: string; key: string } {
  generated ??= (() => {
    const { cert, private: key } = generate([{ name: 'commonName', value: COMMON_NAME }], {
      keySize: 2048,
      days: 30,
      algorithm: 'sha256',
      extensions: [
        { name: 'basicConstraints', cA: true },
        { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, keyCertSign: true },
        { name: 'extKeyUsage', serverAuth: true },
        {
          name: 'subjectAltName',
          altNames: [
            ...SAN_DNS_NAMES.map(value => ({ type: 2, value })),
            { type: 7, ip: '127.0.0.1' },
            { type: 7, ip: '::1' },
          ],
        },
      ],
    })
    return { cert, key }
  })()
  return generated
}

/**
 * Write the test certificate into a directory, creating it when needed.
 * @param directory - output directory; the fixture's own file names are replaced.
 * @returns the written paths plus the PEM values.
 */
export async function materializeHttpTlsFixture(directory: string): Promise<HttpTlsFixture> {
  const pems = tlsPems()
  const root = resolve(directory)
  const fixture: HttpTlsFixture = {
    certFile: join(root, 'tls-cert.pem'),
    keyFile: join(root, 'tls-key.pem'),
    caFile: join(root, 'tls-ca.pem'),
    cert: pems.cert,
    key: pems.key,
  }
  await mkdir(root, { recursive: true })
  await Promise.all([
    writeFile(fixture.certFile, pems.cert),
    writeFile(fixture.caFile, pems.cert),
    writeFile(fixture.keyFile, pems.key, { mode: 0o600 }),
  ])
  return fixture
}
