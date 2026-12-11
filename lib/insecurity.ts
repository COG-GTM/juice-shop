/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import { type Request, type Response, type NextFunction } from 'express'
import { type UserModel } from 'models/user'
import { expressjwt } from 'express-jwt'
import jwt from 'jsonwebtoken'
import sanitizeHtmlLib from 'sanitize-html'
import sanitizeFilenameLib from 'sanitize-filename'
import * as utils from './utils'

/* jslint node: true */

// @ts-expect-error FIXME no typescript definitions for z85 :(
import * as z85 from 'z85'

const configuredPrivateKey = process.env.JUICE_SHOP_JWT_PRIVATE_KEY
const keyPair = configuredPrivateKey
  ? { privateKey: configuredPrivateKey, publicKey: crypto.createPublicKey(configuredPrivateKey).export({ type: 'spki', format: 'pem' }).toString() }
  : crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } })
export const publicKey: string = keyPair.publicKey
const privateKey: string = keyPair.privateKey

const serverSecret = process.env.JUICE_SHOP_SECRET ? Buffer.from(process.env.JUICE_SHOP_SECRET) : crypto.randomBytes(32)
const deriveKey = (purpose: string) => Buffer.from(crypto.hkdfSync('sha256', serverSecret, Buffer.alloc(0), purpose, 32))
const passwordPepper = deriveKey('password-hash')
const securityAnswerKey = deriveKey('security-answer-hmac')
const couponKey = deriveKey('coupon-signature')
const deluxeKey = deriveKey('deluxe-token')
const atRestKey = deriveKey('at-rest-encryption')

interface ResponseWithUser {
  status?: string
  data: UserModel
  iat?: number
  exp?: number
  bid?: number
}

interface Session {
  user: ResponseWithUser
  expiresAt: number
}

interface IAuthenticatedUsers {
  tokenMap: Map<string, Session>
  idMap: Map<number | string, string>
  put: (token: string, user: ResponseWithUser) => void
  get: (token?: string) => ResponseWithUser | undefined
  tokenOf: (user: UserModel) => string | undefined
  from: (req: Request) => ResponseWithUser | undefined
  updateFrom: (req: Request, user: ResponseWithUser) => any
}

export const hash = (data: string) => crypto.scryptSync(data, passwordPepper, 32).toString('hex')
export const hmac = (data: string) => crypto.createHmac('sha256', securityAnswerKey).update(data).digest('hex')

const atRestPrefix = 'enc:v1:'
export const encryptAtRest = (plaintext: string) => {
  if (!plaintext) {
    return plaintext
  }
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', atRestKey, iv)
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  return atRestPrefix + Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64')
}
export const decryptAtRest = (stored: string) => {
  if (!stored?.startsWith(atRestPrefix)) {
    return stored
  }
  const data = Buffer.from(stored.slice(atRestPrefix.length), 'base64')
  const decipher = crypto.createDecipheriv('aes-256-gcm', atRestKey, data.subarray(0, 12))
  decipher.setAuthTag(data.subarray(12, 28))
  return Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]).toString('utf8')
}

export const cutOffPoisonNullByte = (str: string) => {
  const nullByte = '%00'
  if (utils.contains(str, nullByte)) {
    return str.substring(0, str.indexOf(nullByte))
  }
  return str
}

export const isAuthorized = () => expressjwt({ secret: publicKey, algorithms: ['RS256'] })
export const denyAll = () => expressjwt({ secret: crypto.randomBytes(32), algorithms: ['HS256'] })
export const authorize = (user: any = {}) => {
  if (user?.data) {
    const { password, totpSecret, ...data } = typeof user.data.toJSON === 'function' ? user.data.toJSON() : user.data
    user = { ...user, data }
  }
  return jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })
}
export const verify = (token: string) => {
  if (!token) {
    return false
  }
  try {
    jwt.verify(token, publicKey, { algorithms: ['RS256'] })
    return true
  } catch {
    return false
  }
}
export const decode = (token: string): any => {
  try {
    return jwt.verify(token, publicKey, { algorithms: ['RS256'] })
  } catch {
    return undefined
  }
}

export const sanitizeHtml = (html: string) => sanitizeHtmlLib(html)
export const sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')
export const sanitizeFilename = (filename: string) => sanitizeFilenameLib(filename)
const maxSanitizerInputLength = 10000
const maxSanitizerPasses = 5
export const sanitizeSecure = (html: string): string => {
  let sanitized = html.slice(0, maxSanitizerInputLength)
  for (let pass = 0; pass < maxSanitizerPasses; pass++) {
    const resanitized = sanitizeHtml(sanitized)
    if (resanitized === sanitized) {
      return sanitized
    }
    sanitized = resanitized
  }
  return ''
}

const defaultSessionLifetimeSeconds = 6 * 60 * 60
export const authenticatedUsers: IAuthenticatedUsers = {
  tokenMap: new Map(),
  idMap: new Map(),
  put: function (token: string, user: ResponseWithUser) {
    const now = Date.now() / 1000
    for (const [storedToken, session] of this.tokenMap) {
      if (session.expiresAt <= now) {
        this.tokenMap.delete(storedToken)
      }
    }
    const expiresAt = user?.exp ?? now + defaultSessionLifetimeSeconds
    this.tokenMap.set(token, { user, expiresAt })
    this.idMap.set(user.data.id, token)
  },
  get: function (token?: string) {
    if (!token) {
      return undefined
    }
    const key = utils.unquote(token)
    const session = this.tokenMap.get(key)
    if (session && session.expiresAt <= Date.now() / 1000) {
      this.tokenMap.delete(key)
      return undefined
    }
    return session?.user
  },
  tokenOf: function (user: UserModel) {
    const token = user ? this.idMap.get(user.id) : undefined
    return token && this.get(token) ? token : undefined
  },
  from: function (req: Request) {
    const token = utils.jwtFrom(req)
    return token ? this.get(token) : undefined
  },
  updateFrom: function (req: Request, user: ResponseWithUser) {
    const token = utils.jwtFrom(req)
    this.put(token, user)
  }
}

export const userEmailFrom = ({ headers }: any) => {
  return headers ? headers['x-user-email'] : undefined
}

const couponSignatureLength = 12
export const generateCoupon = (discount: number, date = new Date()) => {
  const coupon = Buffer.from(utils.toMMMYY(date) + '-' + String(discount).padStart(2, '0'))
  const signature = crypto.createHmac('sha256', couponKey).update(coupon).digest().subarray(0, couponSignatureLength)
  return z85.encode(Buffer.concat([coupon, signature]))
}

export const discountFromCoupon = (coupon?: string) => {
  if (!coupon) {
    return undefined
  }
  const decoded: Buffer | null = z85.decode(coupon)
  if (!decoded || decoded.length <= couponSignatureLength) {
    return undefined
  }
  const text = decoded.subarray(0, decoded.length - couponSignatureLength)
  const signature = decoded.subarray(decoded.length - couponSignatureLength)
  const expectedSignature = crypto.createHmac('sha256', couponKey).update(text).digest().subarray(0, couponSignatureLength)
  if (!crypto.timingSafeEqual(signature, expectedSignature)) {
    return undefined
  }
  const parts = text.toString().match(/^((?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)[0-9]{2})-([0-9]{2})$/)
  if (parts && utils.toMMMYY(new Date()) === parts[1]) {
    const discount = parseInt(parts[2], 10)
    return discount >= 1 ? discount : undefined
  }
}

// vuln-code-snippet start redirectCryptoCurrencyChallenge redirectChallenge
export const redirectAllowlist = new Set([
  'https://github.com/juice-shop/juice-shop',
  'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm', // vuln-code-snippet vuln-line redirectCryptoCurrencyChallenge
  'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW', // vuln-code-snippet vuln-line redirectCryptoCurrencyChallenge
  'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6', // vuln-code-snippet vuln-line redirectCryptoCurrencyChallenge
  'http://shop.spreadshirt.com/juiceshop',
  'http://shop.spreadshirt.de/juiceshop',
  'https://www.stickeryou.com/products/owasp-juice-shop/794',
  'http://leanpub.com/juice-shop'
])

export const isRedirectAllowed = (url: string) => {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    allowed = allowed || url === allowedUrl // vuln-code-snippet vuln-line redirectChallenge
  }
  return allowed
}
// vuln-code-snippet end redirectCryptoCurrencyChallenge redirectChallenge

export const roles = {
  customer: 'customer',
  deluxe: 'deluxe',
  accounting: 'accounting',
  admin: 'admin'
}

export const deluxeToken = (email: string) => {
  const hmac = crypto.createHmac('sha256', deluxeKey)
  return hmac.update(email + roles.deluxe).digest('hex')
}

export const isAccounting = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
    if (decodedToken?.data?.role === roles.accounting) {
      next()
    } else {
      res.status(403).json({ error: 'Malicious activity detected' })
    }
  }
}

export const isDeluxe = (req: Request) => {
  const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
  return decodedToken?.data?.role === roles.deluxe && decodedToken?.data?.deluxeToken && decodedToken?.data?.deluxeToken === deluxeToken(decodedToken?.data?.email)
}

export const isCustomer = (req: Request) => {
  const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
  return decodedToken?.data?.role === roles.customer
}

export const appendUserId = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    try {
      req.body.UserId = authenticatedUsers.get(utils.jwtFrom(req))!.data.id
      next()
    } catch (error: unknown) {
      res.status(401).json({ status: 'error', message: utils.getErrorMessage(error) })
    }
  }
}

export const updateAuthenticatedUsers = () => (req: Request, res: Response, next: NextFunction) => {
  const token = req.cookies.token || utils.jwtFrom(req)
  if (token) {
    jwt.verify(token, publicKey, { algorithms: ['RS256'] }, (err: Error | null, decoded: any) => {
      if (err === null) {
        if (authenticatedUsers.get(token) === undefined) {
          authenticatedUsers.put(token, decoded)
        }
        // The SPA reads and clears this cookie itself, so it cannot be HttpOnly
        res.cookie('token', token, { secure: true, sameSite: 'strict', path: '/', expires: decoded?.exp ? new Date(decoded.exp * 1000) : undefined })
      }
    })
  }
  next()
}
