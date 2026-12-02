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

const MAX_PAYLOAD_LENGTH = 2000 + String(config.get('challenges.xssBonusPayload') ?? '').length
const MAX_NOTIFICATIONS = 1000

const isValidStringPayload = (data: unknown): data is string => typeof data === 'string' && data.length <= MAX_PAYLOAD_LENGTH

const safeHandler = (handler: (data: unknown) => void) => (data: unknown) => {
  try {
    handler(data)
  } catch (error) {
    logger.warn(`Error while handling websocket event: ${utils.getErrorMessage(error)}`)
  }
}

const globalWithSocketIO = global as typeof globalThis & {
  io: SocketIOClientStatic & Server
}

const registerWebsocketEvents = (server: any) => {
  const io = new Server(server, { cors: { origin: 'http://localhost:4200' }, maxHttpBufferSize: 5e5 })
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

    socket.on('notification received', safeHandler((data) => {
      if (!isValidStringPayload(data)) return
      const i = notifications.findIndex(({ flag }: any) => flag === data)
      if (i > -1) {
        notifications.splice(i, 1)
      }
    }))

    socket.on('verifyLocalXssChallenge', safeHandler((data) => {
      if (!isValidStringPayload(data)) return
      challengeUtils.solveIf(challenges.localXssChallenge, () => { return utils.contains(data, '<iframe src="javascript:alert(`xss`)">') })
      challengeUtils.solveIf(challenges.xssBonusChallenge, () => { return utils.contains(data, config.get('challenges.xssBonusPayload')) })
    }))

    socket.on('verifySvgInjectionChallenge', safeHandler((data) => {
      if (!isValidStringPayload(data)) return
      challengeUtils.solveIf(challenges.svgInjectionChallenge, () => { return /\.\.\/\.\.\/\.\.[\w/-]*?\/redirect\?to=https?:\/\/placecats\.com\/(g\/)?\d+\/\d+/.test(data) && security.isRedirectAllowed(data) })
    }))

    socket.on('verifyCloseNotificationsChallenge', safeHandler((data) => {
      challengeUtils.solveIf(challenges.closeNotificationsChallenge, () => { return Array.isArray(data) && data.length > 1 && data.length <= MAX_NOTIFICATIONS })
    }))
  })
}

export default registerWebsocketEvents
