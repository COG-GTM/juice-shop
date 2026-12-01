/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import dns from 'node:dns'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'

export const MAX_PROFILE_IMAGE_BYTES = 1024 * 1024
export const PROFILE_IMAGE_TIMEOUT_MS = 10000

export class ProfileImageFetchError extends Error {}

export interface ProfileImage {
  data: Buffer
  extension: 'jpg' | 'png' | 'gif'
}

export interface ProfileImageFetchOptions {
  isAllowedAddress?: (address: string) => boolean
  allowedProtocols?: string[]
  timeoutMs?: number
}

const imageTypes: Array<{ contentType: RegExp, extension: ProfileImage['extension'], magic: number[] }> = [
  { contentType: /^image\/(jpeg|jpg|pjpeg)$/, extension: 'jpg', magic: [0xff, 0xd8, 0xff] },
  { contentType: /^image\/png$/, extension: 'png', magic: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] },
  { contentType: /^image\/gif$/, extension: 'gif', magic: [0x47, 0x49, 0x46, 0x38] }
]

const blockedIpv4Ranges = new net.BlockList()
const blockedIpv6Ranges = new net.BlockList()
for (const [address, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['168.63.129.16', 32], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
] as const) blockedIpv4Ranges.addSubnet(address, prefix, 'ipv4')
for (const [address, prefix] of [
  ['::', 96], ['::ffff:0:0', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64], ['2001::', 23],
  ['2001:db8::', 32], ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]
] as const) blockedIpv6Ranges.addSubnet(address, prefix, 'ipv6')

export function isPublicAddress (address: string) {
  const family = net.isIP(address)
  if (family === 4) return !blockedIpv4Ranges.check(address, 'ipv4')
  if (family === 6) return !blockedIpv6Ranges.check(address, 'ipv6')
  return false
}

const DEFAULT_ALLOWED_PROTOCOLS = ['http:', 'https:']

// Ports the Fetch standard refuses because they belong to non-HTTP protocols
const BLOCKED_PORTS = new Set([
  1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179,
  389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061,
  6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080
])

export function parseProfileImageUrl (rawUrl: unknown, allowedProtocols = DEFAULT_ALLOWED_PROTOCOLS) {
  if (typeof rawUrl !== 'string') throw new ProfileImageFetchError('profile image URL must be a string')
  let url: URL
  try {
    url = new URL(rawUrl)
  } catch {
    throw new ProfileImageFetchError('profile image URL is not a valid absolute URL')
  }
  if (!allowedProtocols.includes(url.protocol)) throw new ProfileImageFetchError(`profile image URL must use ${allowedProtocols.map(p => p.replace(':', '')).join(' or ')}`)
  if (url.username || url.password) throw new ProfileImageFetchError('profile image URL must not contain credentials')
  if (url.port !== '' && BLOCKED_PORTS.has(Number(url.port))) throw new ProfileImageFetchError('profile image URL port is not allowed')
  return url
}

function detectImageType (contentType: string, data: Buffer) {
  const mediaType = contentType.split(';')[0].trim().toLowerCase()
  const type = imageTypes.find(candidate => candidate.contentType.test(mediaType))
  if (!type) throw new ProfileImageFetchError('profile image must be a JPEG, PNG or GIF image')
  if (data.length < type.magic.length || type.magic.some((byte, i) => data[i] !== byte)) {
    throw new ProfileImageFetchError('profile image content does not match its content type')
  }
  return type.extension
}

async function resolveAll (hostname: string) {
  return await new Promise<dns.LookupAddress[]>((resolve, reject) => {
    dns.lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
      if (err) reject(err)
      else resolve(addresses)
    })
  })
}

async function resolveWithin (hostname: string, timeoutMs: number) {
  let timer: NodeJS.Timeout | undefined
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => { reject(new ProfileImageFetchError('profile image request timed out')) }, timeoutMs)
  })
  try {
    return await Promise.race([resolveAll(hostname), timeout])
  } finally {
    clearTimeout(timer)
  }
}

export async function fetchProfileImage (rawUrl: unknown, { isAllowedAddress = isPublicAddress, allowedProtocols = DEFAULT_ALLOWED_PROTOCOLS, timeoutMs = PROFILE_IMAGE_TIMEOUT_MS }: ProfileImageFetchOptions = {}): Promise<ProfileImage> {
  const url = parseProfileImageUrl(rawUrl, allowedProtocols)
  const host = url.hostname.replace(/^\[(.*)\]$/, '$1')
  if (net.isIP(host) !== 0 && !isAllowedAddress(host)) throw new ProfileImageFetchError('profile image host is not allowed')

  const startedAt = performance.now()
  // Vet every resolved address, then connect to the vetted IP itself so DNS rebinding cannot swap in an internal one
  const addresses = net.isIP(host) !== 0 ? [{ address: host }] : await resolveWithin(host, timeoutMs)
  if (addresses.length === 0 || addresses.some(({ address }) => !isAllowedAddress(address))) {
    throw new ProfileImageFetchError('profile image host is not allowed')
  }
  const remainingMs = timeoutMs - (performance.now() - startedAt)
  if (remainingMs <= 0) throw new ProfileImageFetchError('profile image request timed out')
  const target: https.RequestOptions = {
    protocol: url.protocol,
    hostname: addresses[0].address,
    port: url.port,
    path: url.pathname + url.search,
    servername: net.isIP(host) === 0 ? host : undefined,
    agent: false,
    timeout: remainingMs,
    headers: { host: url.host, accept: 'image/jpeg, image/png, image/gif', 'accept-encoding': 'identity' }
  }

  const client = url.protocol === 'https:' ? https : http
  return await new Promise<ProfileImage>((resolve, reject) => {
    const deadline = setTimeout(() => { req.destroy(new ProfileImageFetchError('profile image request timed out')) }, remainingMs)
    const settle = (error: unknown, image?: ProfileImage) => {
      clearTimeout(deadline)
      if (image) resolve(image)
      else reject(error)
    }
    // http(s).get never follows redirects, so a 3xx towards an internal host is rejected like any other non-200
    const req = client.get(target, (res) => {
      const fail = (message: string) => {
        res.destroy()
        settle(new ProfileImageFetchError(message))
      }
      if (res.statusCode !== 200) return fail(`profile image URL returned status ${res.statusCode}`)
      const contentType = res.headers['content-type'] ?? ''
      if (!/^image\//i.test(contentType)) return fail('profile image URL did not return an image')
      if (Number(res.headers['content-length'] ?? 0) > MAX_PROFILE_IMAGE_BYTES) return fail('profile image is too large')
      const chunks: Buffer[] = []
      let size = 0
      res.on('data', (chunk: Buffer) => {
        size += chunk.length
        if (size > MAX_PROFILE_IMAGE_BYTES) return fail('profile image is too large')
        chunks.push(chunk)
      })
      res.on('end', () => {
        if (size > MAX_PROFILE_IMAGE_BYTES) return
        try {
          const data = Buffer.concat(chunks)
          settle(null, { data, extension: detectImageType(contentType, data) })
        } catch (error) {
          settle(error)
        }
      })
      res.on('error', settle)
    })
    req.on('upgrade', (res, socket) => {
      socket.destroy()
      settle(new ProfileImageFetchError(`profile image URL returned status ${res.statusCode}`))
    })
    req.on('timeout', () => req.destroy(new ProfileImageFetchError('profile image request timed out')))
    req.on('error', settle)
  })
}
