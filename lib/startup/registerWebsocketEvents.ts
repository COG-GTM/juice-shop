/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import config from 'config'
import * as utils from '../utils'
import { Server } from 'socket.io'
import jws from 'jws'
import { notifications, challenges } from '../../data/datacache'
import * as challengeUtils from '../challengeUtils'
import * as security from '../insecurity'

let firstConnectedSocket: any = null

const globalWithSocketIO = global as typeof globalThis & {
  io: SocketIOClientStatic & Server
}

const CLIENT_ID_PATTERN = /^[a-f0-9]{32}$/
const MAX_TRACKED_CLIENTS = 1000
const acknowledgedNotifications = new Map<string, WeakSet<object>>()

export const isAuthenticated = (user?: { exp?: number }) => user !== undefined && (user.exp === undefined || user.exp * 1000 > Date.now())

export const socketUserFrom = (handshake: any): { id: number, exp?: number } | undefined => {
  const token = handshake?.auth?.token
  if (typeof token !== 'string') return undefined
  try {
    if (jws.decode(token)?.header?.alg !== 'RS256' || !security.verify(token)) return undefined
    const payload = security.decode(token) as { exp?: number, data?: { id?: number } } | undefined
    if (typeof payload?.data?.id !== 'number') return undefined
    const user = { id: payload.data.id, exp: typeof payload.exp === 'number' ? payload.exp : undefined }
    return isAuthenticated(user) ? user : undefined
  } catch {
    return undefined
  }
}

export const socketClientKeyOf = (socket: any) => {
  const clientId = socket?.handshake?.auth?.clientId
  return typeof clientId === 'string' && CLIENT_ID_PATTERN.test(clientId) ? `client:${clientId}` : `socket:${socket.id}`
}

const acknowledge = (clientKey: string, notification: object) => {
  let acknowledged = acknowledgedNotifications.get(clientKey)
  if (!acknowledged) {
    if (acknowledgedNotifications.size >= MAX_TRACKED_CLIENTS) {
      acknowledgedNotifications.delete(acknowledgedNotifications.keys().next().value as string)
    }
    acknowledged = new WeakSet<object>()
    acknowledgedNotifications.set(clientKey, acknowledged)
  }
  acknowledged.add(notification)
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

    const user = socketUserFrom(socket.handshake)
    const clientKey = socketClientKeyOf(socket)

    notifications.forEach((notification: any) => {
      if (!acknowledgedNotifications.get(clientKey)?.has(notification)) {
        socket.emit('challenge solved', notification)
      }
    })

    socket.on('notification received', (data: any) => {
      if (typeof data !== 'string') return
      const acknowledged = acknowledgedNotifications.get(clientKey)
      const notification = notifications.find((notification: any) => notification.flag === data && !acknowledged?.has(notification))
      if (notification) {
        acknowledge(clientKey, notification)
      }
    })

    socket.on('disconnect', () => {
      if (clientKey.startsWith('socket:')) {
        acknowledgedNotifications.delete(clientKey)
      }
    })

    socket.on('verifyLocalXssChallenge', (data: any) => {
      if (!isAuthenticated(user) || typeof data !== 'string') return
      challengeUtils.solveIf(challenges.localXssChallenge, () => { return utils.contains(data, '<iframe src="javascript:alert(`xss`)">') })
      challengeUtils.solveIf(challenges.xssBonusChallenge, () => { return utils.contains(data, config.get('challenges.xssBonusPayload')) })
    })

    socket.on('verifySvgInjectionChallenge', (data: any) => {
      if (!isAuthenticated(user) || typeof data !== 'string') return
      challengeUtils.solveIf(challenges.svgInjectionChallenge, () => { return data?.match(/.*\.\.\/\.\.\/\.\.[\w/-]*?\/redirect\?to=https?:\/\/placecats.com\/(g\/)?[\d]+\/[\d]+.*/) && security.isRedirectAllowed(data) })
    })

    socket.on('verifyCloseNotificationsChallenge', (data: any) => {
      if (!isAuthenticated(user)) return
      challengeUtils.solveIf(challenges.closeNotificationsChallenge, () => { return Array.isArray(data) && data.length > 1 })
    })
  })
}

export default registerWebsocketEvents
