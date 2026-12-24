/**
 * HTTP endpoint address policy shared by configuration validation and the HTTP
 * collection client: IP/CIDR parsing, address classification, and allowlist
 * checks that keep private, loopback, link-local, and metadata addresses out
 * of production collection (§6.4).
 */

/** Deployment provenance used to relax address policy for explicit test fixtures. */
export type HttpProvenance = 'PRODUCTION' | 'TEST_FIXTURE'

/** Parsed IPv4 or IPv6 address as raw network-order bytes. */
export interface ParsedIpAddress {
  readonly version: 4 | 6
  readonly bytes: Uint8Array
}

/** Parsed CIDR block with masked network bytes and prefix length. */
export interface ParsedCidrBlock {
  readonly version: 4 | 6
  readonly bytes: Uint8Array
  readonly prefixLength: number
}

/** Security classification of an IP address. */
export type IpAddressClass = 'PUBLIC' | 'PRIVATE' | 'LOOPBACK' | 'LINK_LOCAL' | 'METADATA' | 'RESERVED' | 'MULTICAST' | 'UNSPECIFIED'

function parseIpv4Bytes(value: string): Uint8Array | undefined {
  const parts = value.split('.')
  if (parts.length !== 4) return undefined
  const bytes = new Uint8Array(4)
  for (let index = 0; index < 4; index += 1) {
    const part = parts[index] ?? ''
    if (!/^(?:0|[1-9][0-9]{0,2})$/u.test(part)) return undefined
    const parsed = Number(part)
    if (parsed > 255) return undefined
    bytes[index] = parsed
  }
  return bytes
}

function parseIpv6Bytes(value: string): Uint8Array | undefined {
  if (value.length === 0 || value.includes('%') || value.includes('[') || value.includes(']')) return undefined
  let normalized = value.toLowerCase()
  const lastColon = normalized.lastIndexOf(':')
  if (lastColon < 0) return undefined
  const tail = normalized.slice(lastColon + 1)
  if (tail.includes('.')) {
    const v4 = parseIpv4Bytes(tail)
    if (v4 === undefined) return undefined
    const high = (((v4[0] ?? 0) << 8) | (v4[1] ?? 0)).toString(16)
    const low = (((v4[2] ?? 0) << 8) | (v4[3] ?? 0)).toString(16)
    normalized = `${normalized.slice(0, lastColon + 1)}${high}:${low}`
  }
  const halves = normalized.split('::')
  if (halves.length > 2) return undefined
  const parseGroups = (text: string): number[] | undefined => {
    if (text === '') return []
    const result: number[] = []
    for (const group of text.split(':')) {
      if (!/^[0-9a-f]{1,4}$/u.test(group)) return undefined
      result.push(Number.parseInt(group, 16))
    }
    return result
  }
  let groups: number[]
  if (halves.length === 2) {
    const left = parseGroups(halves[0] ?? '')
    const right = parseGroups(halves[1] ?? '')
    if (left === undefined || right === undefined) return undefined
    if (left.length + right.length >= 8) return undefined
    groups = [...left, ...new Array<number>(8 - left.length - right.length).fill(0), ...right]
  } else {
    const only = parseGroups(normalized)
    if (only === undefined || only.length !== 8) return undefined
    groups = only
  }
  const bytes = new Uint8Array(16)
  for (let index = 0; index < 8; index += 1) {
    const group = groups[index] ?? 0
    bytes[index * 2] = (group >> 8) & 0xff
    bytes[index * 2 + 1] = group & 0xff
  }
  return bytes
}

/**
 * Parse an IPv4 or IPv6 literal without DNS resolution.
 * @param value - address text.
 * @returns parsed address, or undefined when the text is not an IP literal.
 */
export function parseIpAddress(value: string): ParsedIpAddress | undefined {
  if (value.includes(':')) {
    const bytes = parseIpv6Bytes(value)
    return bytes === undefined ? undefined : { version: 6, bytes }
  }
  const bytes = parseIpv4Bytes(value)
  return bytes === undefined ? undefined : { version: 4, bytes }
}

function maskBytes(bytes: Uint8Array, prefixLength: number): Uint8Array {
  const masked = new Uint8Array(bytes.length)
  for (let index = 0; index < bytes.length; index += 1) {
    const bitsBefore = index * 8
    if (bitsBefore >= prefixLength) break
    const remaining = prefixLength - bitsBefore
    const mask = remaining >= 8 ? 0xff : (0xff << (8 - remaining)) & 0xff
    masked[index] = (bytes[index] ?? 0) & mask
  }
  return masked
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false
  }
  return true
}

/**
 * Parse a CIDR block whose host bits are zero.
 * @param value - CIDR text such as `203.0.113.0/24`.
 * @returns parsed block, or undefined when invalid.
 */
export function parseCidrBlock(value: string): ParsedCidrBlock | undefined {
  const slash = value.indexOf('/')
  if (slash <= 0 || value.indexOf('/', slash + 1) !== -1) return undefined
  const address = parseIpAddress(value.slice(0, slash))
  if (address === undefined) return undefined
  const prefixText = value.slice(slash + 1)
  if (!/^(?:0|[1-9][0-9]{0,2})$/u.test(prefixText)) return undefined
  const prefixLength = Number(prefixText)
  const maximum = address.version === 4 ? 32 : 128
  if (prefixLength > maximum) return undefined
  const masked = maskBytes(address.bytes, prefixLength)
  if (!bytesEqual(masked, address.bytes)) return undefined
  return { version: address.version, bytes: masked, prefixLength }
}

/**
 * Test whether an address falls inside a CIDR block of the same IP version.
 * @param address - parsed address.
 * @param cidr - parsed CIDR block.
 * @returns true when the address is within the block.
 */
export function ipAddressInCidr(address: ParsedIpAddress, cidr: ParsedCidrBlock): boolean {
  if (address.version !== cidr.version) return false
  return bytesEqual(maskBytes(address.bytes, cidr.prefixLength), cidr.bytes)
}

function parseBlockedCidr(value: string): ParsedCidrBlock {
  const parsed = parseCidrBlock(value)
  if (parsed === undefined) throw new Error(`Invalid built-in blocked CIDR block: ${value}`)
  return parsed
}

const BLOCKED_V4_RANGES: ReadonlyArray<{ readonly cidr: ParsedCidrBlock; readonly productionOnly: boolean }> = [
  '169.254.169.254/32',
  '169.254.170.2/32',
  '100.100.100.200/32',
  '192.0.0.192/32',
  '169.254.0.0/16',
  '0.0.0.0/8',
  '224.0.0.0/4',
  '100.64.0.0/10',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '240.0.0.0/4',
].map(cidr => ({ cidr: parseBlockedCidr(cidr), productionOnly: false })).concat([
  '127.0.0.0/8',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
].map(cidr => ({ cidr: parseBlockedCidr(cidr), productionOnly: true })))

const BLOCKED_V6_RANGES: ReadonlyArray<{ readonly cidr: ParsedCidrBlock; readonly productionOnly: boolean }> = [
  '::/128',
  '::1/128',
  'fd00:ec2::254/128',
  'fe80::/10',
  'ff00::/8',
  '2001:db8::/32',
  '64:ff9b::/96',
  '2001::/32',
  '2002::/16',
  '100::/64',
  '::/96',
  '::ffff:0:0/96',
].map(cidr => ({ cidr: parseBlockedCidr(cidr), productionOnly: false })).concat([
  'fc00::/7',
].map(cidr => ({ cidr: parseBlockedCidr(cidr), productionOnly: true })))

function v4ToBytes(first: number, second: number, third: number, fourth: number): Uint8Array {
  return new Uint8Array([first, second, third, fourth])
}

function classifyIpv4(bytes: Uint8Array): IpAddressClass {
  const a = bytes[0] ?? 0
  const b = bytes[1] ?? 0
  const c = bytes[2] ?? 0
  const metadata = [
    v4ToBytes(169, 254, 169, 254),
    v4ToBytes(169, 254, 170, 2),
    v4ToBytes(100, 100, 100, 200),
    v4ToBytes(192, 0, 0, 192),
  ]
  if (metadata.some(entry => bytesEqual(entry, bytes))) return 'METADATA'
  if (a === 169 && b === 254) return 'LINK_LOCAL'
  if (a === 127) return 'LOOPBACK'
  if (a === 0) return 'UNSPECIFIED'
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'PRIVATE'
  if (a >= 224 && a <= 239) return 'MULTICAST'
  if ((a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0 && c === 0) || (a === 192 && b === 0 && c === 2)
    || (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100)
    || (a === 203 && b === 0 && c === 113) || a >= 240) {
    return 'RESERVED'
  }
  return 'PUBLIC'
}

function isZeroRange(bytes: Uint8Array, start: number, end: number): boolean {
  for (let index = start; index < end; index += 1) {
    if (bytes[index] !== 0) return false
  }
  return true
}

function classifyIpv6(bytes: Uint8Array): IpAddressClass {
  const first = bytes[0] ?? 0
  const second = bytes[1] ?? 0
  if (isZeroRange(bytes, 0, 10) && bytes[10] === 0xff && bytes[11] === 0xff) {
    return classifyIpv4(bytes.slice(12, 16))
  }
  if (isZeroRange(bytes, 0, 16)) return 'UNSPECIFIED'
  if (isZeroRange(bytes, 0, 15) && bytes[15] === 1) return 'LOOPBACK'
  if (isZeroRange(bytes, 0, 12)) return 'RESERVED'
  if (first === 0xfd && second === 0x00 && bytes[2] === 0x0e && bytes[3] === 0xc2
    && isZeroRange(bytes, 4, 14) && bytes[14] === 0x02 && bytes[15] === 0x54) return 'METADATA'
  if (first === 0xfe && (second & 0xc0) === 0x80) return 'LINK_LOCAL'
  if ((first & 0xfe) === 0xfc) return 'PRIVATE'
  if (first === 0xff) return 'MULTICAST'
  const reserved = (
    (first === 0x20 && second === 0x01 && bytes[2] === 0x0d && bytes[3] === 0xb8)
    || (first === 0x20 && second === 0x01 && bytes[2] === 0x00 && bytes[3] === 0x00)
    || (first === 0x20 && second === 0x02)
    || (first === 0x00 && second === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b)
    || (first === 0x01 && second === 0x00 && isZeroRange(bytes, 2, 8))
  )
  if (reserved) return 'RESERVED'
  return 'PUBLIC'
}

/**
 * Classify an IP address for allowlist policy.
 * @param address - parsed address.
 * @returns address class.
 */
export function classifyIpAddress(address: ParsedIpAddress): IpAddressClass {
  return address.version === 4 ? classifyIpv4(address.bytes) : classifyIpv6(address.bytes)
}

/**
 * Check whether an address is permitted by collection policy. Metadata,
 * link-local, multicast, unspecified, and reserved addresses are always
 * rejected; loopback and private addresses are accepted only for explicit
 * TEST_FIXTURE configurations.
 * @param address - parsed address.
 * @param provenance - configuration provenance.
 * @returns true when the address may be contacted.
 */
export function isAddressAllowedByPolicy(address: ParsedIpAddress, provenance: HttpProvenance): boolean {
  const kind = classifyIpAddress(address)
  if (kind === 'PUBLIC') return true
  if (provenance === 'TEST_FIXTURE' && (kind === 'LOOPBACK' || kind === 'PRIVATE')) return true
  return false
}

const METADATA_HOSTNAMES = new Set([
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'instance-data.ec2.internal',
])

/**
 * Normalize a hostname for allowlist comparison: lowercase, no trailing dot,
 * no IPv6 brackets. Returns undefined for malformed hostnames.
 * @param hostname - hostname or IP literal.
 * @returns normalized hostname, or undefined when invalid.
 */
export function normalizeHttpHostname(hostname: string): string | undefined {
  let value = hostname.toLowerCase()
  if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1)
  if (value.endsWith('.')) value = value.slice(0, -1)
  if (value.length === 0 || value.length > 253) return undefined
  if (parseIpAddress(value) !== undefined) return value
  for (const label of value.split('.')) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label)) return undefined
  }
  return value
}

/**
 * Check whether a hostname is blocked by collection policy. Metadata
 * hostnames are always blocked; localhost names are blocked in production.
 * @param hostname - hostname or IP literal.
 * @param provenance - configuration provenance.
 * @returns true when the hostname must not be contacted.
 */
export function isHostnameBlocked(hostname: string, provenance: HttpProvenance): boolean {
  const normalized = normalizeHttpHostname(hostname)
  if (normalized === undefined) return true
  const address = parseIpAddress(normalized)
  if (address !== undefined) return !isAddressAllowedByPolicy(address, provenance)
  if (METADATA_HOSTNAMES.has(normalized)) return true
  if (normalized === 'localhost' || normalized.endsWith('.localhost')) return provenance === 'PRODUCTION'
  return false
}

/**
 * Check whether an allowlisted CIDR block overlaps a blocked address range.
 * @param cidr - parsed CIDR block.
 * @param provenance - configuration provenance.
 * @returns true when any address in the block is blocked.
 */
export function cidrOverlapsBlockedAddress(cidr: ParsedCidrBlock, provenance: HttpProvenance): boolean {
  const ranges = cidr.version === 4 ? BLOCKED_V4_RANGES : BLOCKED_V6_RANGES
  for (const range of ranges) {
    if (range.productionOnly && provenance !== 'PRODUCTION') continue
    if (range.cidr.version !== cidr.version) continue
    const shared = Math.min(range.cidr.prefixLength, cidr.prefixLength)
    if (bytesEqual(maskBytes(range.cidr.bytes, shared), maskBytes(cidr.bytes, shared))) return true
  }
  return false
}

const UNSAFE_HTTP_PARAMETER_VALUE_PATTERN = /[\x00-\x20\x7f/\\?#]/u

/**
 * Check whether a bound HTTP template parameter value is safe: no control
 * characters, whitespace, path separators, query/fragment delimiters, or
 * traversal sequences.
 * @param value - parameter value supplied for an HTTP template.
 * @returns true when the value may be encoded into a path or query.
 */
export function isSafeHttpParameterValue(value: string): boolean {
  if (value.length === 0 || value.includes('..')) return false
  return !UNSAFE_HTTP_PARAMETER_VALUE_PATTERN.test(value)
}
