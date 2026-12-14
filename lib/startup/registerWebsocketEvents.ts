/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import config from 'config'
import * as utils from '../utils'
import { Server } from 'socket.io'
import { notifications, challenges } from '../../data/datacache'
import * as challengeUtils from '../challengeUtils'
import * as security from '../insecurity'
import logger from '../logger'

let firstConnectedSocket: any = null

const maxVerificationPayloadLength = 2048

const globalWithSocketIO = global as typeof globalThis & {
  io: SocketIOClientStatic & Server
}

function safely (handler: () => void) {
  try {
    handler()
  } catch (error) {
    logger.warn('Failed to handle websocket message: ' + utils.getErrorMessage(error))
  }
}

const registerWebsocketEvents = (server: any) => {
  const io = new Server(server, { cors: { origin: 'http://localhost:4200' }, maxHttpBufferSize: 100000 })
  // @ts-expect-error FIXME Type safety issue when setting global socket-io object
  globalWithSocketIO.io = io

  io.on('connection', (socket: any) => {
    if (firstConnectedSocket === null) {
      socket.emit('server started')
      firstConnectedSocket = socket.id
    }

    const token: unknown = socket.handshake.auth?.token
    let authenticated = false
    try {
      authenticated = typeof token === 'string' && security.verify(token) && !!(security.decode(token) as { data?: { id?: number } } | undefined)?.data?.id
    } catch {}
    socket.join(authenticated ? challengeUtils.authenticatedSocketsRoom : challengeUtils.anonymousSocketsRoom)

    notifications.forEach((notification: any) => {
      socket.emit('challenge solved', authenticated ? notification : { ...notification, flag: undefined })
    })

    socket.on('notification received', (data: unknown) => {
      if (typeof data !== 'string') return
      const i = notifications.findIndex(({ key, flag }: any) => key === data || (authenticated && flag === data))
      if (i > -1) {
        notifications.splice(i, 1)
      }
    })

    if (!authenticated) {
      return
    }

    socket.on('verifyLocalXssChallenge', (data: unknown) => {
      if (typeof data !== 'string' || data.length > maxVerificationPayloadLength) return
      safely(() => {
        challengeUtils.solveIf(challenges.localXssChallenge, () => { return utils.contains(data, '<iframe src="javascript:alert(`xss`)">') })
        challengeUtils.solveIf(challenges.xssBonusChallenge, () => { return utils.contains(data, config.get('challenges.xssBonusPayload')) })
      })
    })

    socket.on('verifySvgInjectionChallenge', (data: unknown) => {
      if (typeof data !== 'string' || data.length > maxVerificationPayloadLength) return
      safely(() => {
        challengeUtils.solveIf(challenges.svgInjectionChallenge, () => { return /\.\.\/\.\.\/\.\.[\w/-]*?\/redirect\?to=https?:\/\/placecats.com\/(g\/)?\d+\/\d+/.test(data) && security.isRedirectAllowed(data) })
      })
    })

    socket.on('verifyCloseNotificationsChallenge', (data: unknown) => {
      safely(() => {
        challengeUtils.solveIf(challenges.closeNotificationsChallenge, () => { return Array.isArray(data) && data.length > 1 })
      })
    })
  })
}

export default registerWebsocketEvents
