/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import config from 'config'
import * as utils from '../utils'
import { Server } from 'socket.io'
import { notifications, challenges } from '../../data/datacache'
import * as challengeUtils from '../challengeUtils'
import * as security from '../insecurity'

let firstConnectedSocket: any = null

const globalWithSocketIO = global as typeof globalThis & {
  io: SocketIOClientStatic & Server
}

const tokenFromCookieHeader = (cookieHeader?: string) => {
  const cookie = cookieHeader?.split(';').map((c) => c.trim()).find((c) => c.startsWith('token='))
  return cookie ? decodeURIComponent(cookie.substring('token='.length)) : undefined
}

const verifiedClaims = (token: string) => {
  const [header, payload, signature] = token.split('.')
  if (!header || !payload || !signature) return undefined
  if (JSON.parse(Buffer.from(header, 'base64url').toString()).alg !== 'RS256') return undefined
  if (!crypto.verify('RSA-SHA256', Buffer.from(`${header}.${payload}`), security.publicKey, Buffer.from(signature, 'base64url'))) return undefined
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString())
  if (typeof claims?.exp === 'number' && claims.exp * 1000 <= Date.now()) return undefined
  return claims
}

const isAuthenticated = (socket: any, eventToken?: unknown) => {
  try {
    const token = typeof eventToken === 'string' && eventToken !== ''
      ? eventToken
      : socket.handshake?.auth?.token ?? tokenFromCookieHeader(socket.handshake?.headers?.cookie)
    if (typeof token !== 'string' || token === '') return false
    return !!verifiedClaims(token)?.data
  } catch {
    return false
  }
}

const registerWebsocketEvents = (server: any) => {
  const io = new Server(server, { cors: { origin: 'http://localhost:4200' } })
  // @ts-expect-error FIXME Type safety issue when setting global socket-io object
  globalWithSocketIO.io = io

  io.on('connection', (socket: any) => {
    if (firstConnectedSocket === null) {
      socket.emit('server started')
      firstConnectedSocket = socket.id
    }

    notifications.forEach((notification: any) => {
      socket.emit('challenge solved', notification)
    })

    socket.on('notification received', (data: any) => {
      const i = notifications.findIndex(({ flag }: any) => flag === data)
      if (i > -1) {
        notifications.splice(i, 1)
      }
    })

    socket.on('verifyLocalXssChallenge', (data: any, token?: unknown) => {
      if (!isAuthenticated(socket, token)) return
      challengeUtils.solveIf(challenges.localXssChallenge, () => { return utils.contains(data, '<iframe src="javascript:alert(`xss`)">') })
      challengeUtils.solveIf(challenges.xssBonusChallenge, () => { return utils.contains(data, config.get('challenges.xssBonusPayload')) })
    })

    socket.on('verifySvgInjectionChallenge', (data: any, token?: unknown) => {
      if (!isAuthenticated(socket, token)) return
      challengeUtils.solveIf(challenges.svgInjectionChallenge, () => { return data?.match(/.*\.\.\/\.\.\/\.\.[\w/-]*?\/redirect\?to=https?:\/\/placecats.com\/(g\/)?[\d]+\/[\d]+.*/) && security.isRedirectAllowed(data) })
    })

    socket.on('verifyCloseNotificationsChallenge', (data: any, token?: unknown) => {
      if (!isAuthenticated(socket, token)) return
      challengeUtils.solveIf(challenges.closeNotificationsChallenge, () => { return Array.isArray(data) && data.length > 1 })
    })
  })
}

export default registerWebsocketEvents
