/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import crypto from 'node:crypto'
import { type Request, type Response, type NextFunction } from 'express'
import { type UserModel } from 'models/user'
import expressJwt from 'express-jwt'
import jwt from 'jsonwebtoken'
import jws from 'jws'
import sanitizeHtmlLib from 'sanitize-html'
import sanitizeFilenameLib from 'sanitize-filename'
import * as utils from './utils'

/* jslint node: true */

// @ts-expect-error FIXME no typescript definitions for z85 :(
import * as z85 from 'z85'

export const publicKey = fs ? fs.readFileSync('encryptionkeys/jwt.pub', 'utf8') : 'placeholder-public-key'
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6syCEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQABAoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLtyg6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5HfUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wumm2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinrutZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7TnkzeJS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=\r\n-----END RSA PRIVATE KEY-----'

interface ResponseWithUser {
  status?: string
  data: UserModel
  iat?: number
  exp?: number
  bid?: number
}

interface IAuthenticatedUsers {
  tokenMap: Map<string, ResponseWithUser>
  idMap: Map<string, string>
  revokedTokens: Map<string, number>
  sessionExpiries: Map<string, number>
  put: (token: string, user: ResponseWithUser) => void
  get: (token?: string) => ResponseWithUser | undefined
  tokenOf: (user: UserModel) => string | undefined
  from: (req: Request) => ResponseWithUser | undefined
  updateFrom: (req: Request, user: ResponseWithUser) => any
  remove: (token?: string) => void
  isRevoked: (token?: string) => boolean
  prune: () => void
}

export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')

export const cutOffPoisonNullByte = (str: string) => {
  const nullByte = '%00'
  if (utils.contains(str, nullByte)) {
    return str.substring(0, str.indexOf(nullByte))
  }
  return str
}

const sessionLifetimeInMinutes = 6 * 60
const pruneIntervalInMs = 60 * 1000
let lastPrunedAt = 0

export const isAuthorized = () => {
  const checkJwt = expressJwt(({ secret: publicKey }) as any)
  return (req: Request, res: Response, next: NextFunction) => {
    checkJwt(req, res, (error?: unknown) => {
      if (error !== undefined && error !== null) {
        next(error)
      } else if (!isLiveSession(utils.jwtFrom(req))) {
        res.status(401).json({ status: 'error', message: 'Session has been terminated' })
      } else {
        next()
      }
    })
  }
}
export const denyAll = () => expressJwt({ secret: '' + Math.random() } as any)
export const authorize = (user = {}) => jwt.sign({ ...user, jti: crypto.randomUUID() }, privateKey, { expiresInMinutes: sessionLifetimeInMinutes, algorithm: 'RS256' } as jwt.SignOptions)
export const verify = (token: string) => token ? (jws.verify as ((token: string, secret: string) => boolean))(token, publicKey) : false
export const decode = (token: string) => { return jws.decode(token)?.payload }

const sessionExpiryOf = (token: string): number | undefined => {
  try {
    if (!verify(token)) {
      return undefined
    }
    const decoded = jws.decode(token)
    if (decoded?.header?.alg !== 'RS256') {
      return undefined
    }
    const claims = typeof decoded.payload === 'string' ? JSON.parse(decoded.payload) : decoded.payload
    if (typeof claims?.exp === 'number') {
      return claims.exp
    }
    if (typeof claims?.iat === 'number') {
      return claims.iat + sessionLifetimeInMinutes * 60
    }
  } catch {}
  return undefined
}

const isUnexpired = (expiry?: number) => expiry !== undefined && Date.now() / 1000 < expiry

export const verifyUnexpired = (token: string) => isUnexpired(sessionExpiryOf(token))

const isActiveSession = (token: string) => isUnexpired(authenticatedUsers.sessionExpiries.get(token) ?? sessionExpiryOf(token))

const isLiveSession = (token: string) => !authenticatedUsers.isRevoked(token) && isActiveSession(token)

const revocationKey = (token: string) => {
  const parts = utils.unquote(token).split('.')
  if (parts.length !== 3) {
    return parts.join('.')
  }
  const signature = Buffer.from(parts[2].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('base64url')
  return `${parts[0]}.${parts[1]}.${signature}`
}

export const sanitizeHtml = (html: string) => sanitizeHtmlLib(html)
export const sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')
export const sanitizeFilename = (filename: string) => sanitizeFilenameLib(filename)
export const sanitizeSecure = (html: string): string => {
  const sanitized = sanitizeHtml(html)
  if (sanitized === html) {
    return html
  } else {
    return sanitizeSecure(sanitized)
  }
}

export const authenticatedUsers: IAuthenticatedUsers = {
  tokenMap: new Map<string, ResponseWithUser>(),
  idMap: new Map<string, string>(),
  revokedTokens: new Map<string, number>(),
  sessionExpiries: new Map<string, number>(),
  put: function (token: string, user: ResponseWithUser) {
    const now = Date.now()
    if (now < lastPrunedAt || now - lastPrunedAt >= pruneIntervalInMs) {
      lastPrunedAt = now
      this.prune()
    }
    if (this.isRevoked(token)) {
      return
    }
    const expiry = sessionExpiryOf(token)
    if (!isUnexpired(expiry)) {
      return
    }
    this.tokenMap.set(token, user)
    this.sessionExpiries.set(token, expiry as number)
    this.idMap.set(String(user.data.id), token)
  },
  get: function (token?: string) {
    if (!token || typeof token !== 'string') {
      return undefined
    }
    token = utils.unquote(token)
    const user = this.tokenMap.get(token)
    if (user === undefined) {
      return undefined
    }
    if (this.isRevoked(token) || !isUnexpired(this.sessionExpiries.get(token))) {
      discardSessions(this, [token])
      return undefined
    }
    return user
  },
  tokenOf: function (user: UserModel) {
    if (!user) {
      return undefined
    }
    const userId = String(user.id)
    const token = this.idMap.get(userId)
    if (token === undefined || this.get(token) !== undefined) {
      return token
    }
    const repairedToken = this.idMap.get(userId)
    return repairedToken !== undefined && this.get(repairedToken) !== undefined ? repairedToken : undefined
  },
  from: function (req: Request) {
    const token = utils.jwtFrom(req)
    return token ? this.get(token) : undefined
  },
  updateFrom: function (req: Request, user: ResponseWithUser) {
    const token = utils.jwtFrom(req)
    this.put(token, user)
  },
  remove: function (token?: string) {
    if (!token || typeof token !== 'string') {
      return
    }
    token = utils.unquote(token)
    const expiry = this.sessionExpiries.get(token) ?? sessionExpiryOf(token)
    discardSessions(this, [token])
    if (isUnexpired(expiry)) {
      this.revokedTokens.set(revocationKey(token), expiry as number)
    }
  },
  isRevoked: function (token?: string) {
    return typeof token === 'string' && this.revokedTokens.has(revocationKey(token))
  },
  prune: function () {
    const now = Date.now() / 1000
    for (const [token, expiry] of this.revokedTokens) {
      if (now >= expiry) {
        this.revokedTokens.delete(token)
      }
    }
    const expiredTokens = [...this.sessionExpiries].filter(([, expiry]) => now >= expiry).map(([token]) => token)
    discardSessions(this, expiredTokens)
  }
}

function discardSessions (store: IAuthenticatedUsers, tokens: string[]) {
  const usersWithoutSession = new Set<string>()
  for (const token of tokens) {
    const user = store.tokenMap.get(token)
    store.tokenMap.delete(token)
    store.sessionExpiries.delete(token)
    if (user?.data?.id === undefined) {
      continue
    }
    const userId = String(user.data.id)
    if (store.idMap.get(userId) === token) {
      store.idMap.delete(userId)
      usersWithoutSession.add(userId)
    }
  }
  if (usersWithoutSession.size === 0) {
    return
  }
  for (const [otherToken, otherUser] of store.tokenMap) {
    const userId = String(otherUser?.data?.id)
    if (usersWithoutSession.has(userId) && isUnexpired(store.sessionExpiries.get(otherToken)) && !store.isRevoked(otherToken)) {
      store.idMap.set(userId, otherToken)
    }
  }
}

export const userEmailFrom = ({ headers }: any) => {
  return headers ? headers['x-user-email'] : undefined
}

export const generateCoupon = (discount: number, date = new Date()) => {
  const coupon = utils.toMMMYY(date) + '-' + discount
  return z85.encode(coupon)
}

export const discountFromCoupon = (coupon?: string) => {
  if (!coupon) {
    return undefined
  }
  const decoded = z85.decode(coupon)
  if (decoded && (hasValidFormat(decoded.toString()) != null)) {
    const parts = decoded.toString().split('-')
    const validity = parts[0]
    if (utils.toMMMYY(new Date()) === validity) {
      const discount = parts[1]
      return parseInt(discount)
    }
  }
}

function hasValidFormat (coupon: string) {
  return coupon.match(/(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)[0-9]{2}-[0-9]{2}/)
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
    allowed = allowed || url.includes(allowedUrl) // vuln-code-snippet vuln-line redirectChallenge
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
  const hmac = crypto.createHmac('sha256', privateKey)
  return hmac.update(email + roles.deluxe).digest('hex')
}

export const isAccounting = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    const token = utils.jwtFrom(req)
    const decodedToken = isLiveSession(token) && decode(token)
    if (decodedToken?.data?.role === roles.accounting) {
      next()
    } else {
      res.status(403).json({ error: 'Malicious activity detected' })
    }
  }
}

export const isDeluxe = (req: Request) => {
  const decodedToken = isLiveSession(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
  return decodedToken?.data?.role === roles.deluxe && decodedToken?.data?.deluxeToken && decodedToken?.data?.deluxeToken === deluxeToken(decodedToken?.data?.email)
}

export const isCustomer = (req: Request) => {
  const decodedToken = isLiveSession(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
  return decodedToken?.data?.role === roles.customer
}

export const appendUserId = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    try {
      const user = authenticatedUsers.from(req)
      if (user?.data?.id === undefined) {
        res.status(401).json({ status: 'error', message: 'Invalid or expired session' })
        return
      }
      req.body.UserId = user.data.id
      next()
    } catch (error: unknown) {
      res.status(401).json({ status: 'error', message: utils.getErrorMessage(error) })
    }
  }
}

export const updateAuthenticatedUsers = () => (req: Request, res: Response, next: NextFunction) => {
  const token = req.cookies.token || utils.jwtFrom(req)
  if (token) {
    jwt.verify(token, publicKey, (err: Error | null, decoded: any) => {
      if (err === null) {
        if (authenticatedUsers.get(token) === undefined) {
          authenticatedUsers.put(token, decoded)
          if (authenticatedUsers.get(token) !== undefined) {
            res.cookie('token', token)
          }
        }
      }
    })
  }
  next()
}
