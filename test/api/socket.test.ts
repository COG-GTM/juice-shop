/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import type { Express } from 'express'
import * as http from 'http'
import ioClient from 'socket.io-client'
import crypto from 'node:crypto'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import registerWebsocketEvents from '../../lib/startup/registerWebsocketEvents'
import { challenges, notifications } from '../../data/datacache'
import * as challengeUtils from '../../lib/challengeUtils'
import * as security from '../../lib/insecurity'

let app: Express
let server: http.Server
let serverPort: number

before(async () => {
  const result = await createTestApp()
  app = result.app
  await new Promise<void>((resolve) => {
    server = http.createServer(app)
    registerWebsocketEvents(server)
    server.listen(0, () => {
      const addr = server.address()
      if (addr && typeof addr === 'object') {
        serverPort = addr.port
      }
      resolve()
    })
  })
}, { timeout: 60000 })

after(() => {
  if (server) {
    server.close()
  }
})

void describe('WebSocket', () => {
  let socket: ReturnType<typeof ioClient>

  beforeEach(async () => {
    await new Promise<void>((resolve) => {
      socket = ioClient(`http://localhost:${serverPort}`, {
        reconnectionDelay: 0,
        forceNew: true
      })
      socket.on('connect', () => {
        resolve()
      })
    })
  })

  afterEach(() => {
    if (socket.connected) {
      socket.disconnect()
    }
  })

  void it('server handles confirmation messages for emitted challenge resolutions', () => {
    socket.emit('notification received', 'Find the carefully hidden \'Score Board\' page.')
    socket.emit('notification received', 'Provoke an error that is not very gracefully handled.')
    socket.emit('notification received', 'Log in with the administrator\'s user account.')
    socket.emit('notification received', 'Retrieve a list of all user credentials via SQL Injection')
    socket.emit('notification received', 'Post some feedback in another user\'s name.')
    socket.emit('notification received', 'Wherever you go, there you are.')
    socket.emit('notification received', 'Place an order that makes you rich.')
    socket.emit('notification received', 'Access a confidential document.')
    socket.emit('notification received', 'Access a salesman\'s forgotten backup file.')
    socket.emit('notification received', 'Change Bender\'s password into slurmCl4ssic.')
    socket.emit('notification received', 'Apply some advanced cryptanalysis to find the real easter egg.')
    assert.ok(true)
  })

  void it('server handles confirmation message for a non-existent challenge', () => {
    socket.emit('notification received', 'Emit a confirmation for a challenge that was never emitted!')
    assert.ok(true)
  })

  void it('server handles empty confirmation message', () => {
    socket.emit('notification received', undefined)
    assert.ok(true)
  })
})

async function connect (options: object = {}): Promise<ReturnType<typeof ioClient>> {
  return await new Promise((resolve) => {
    const client = ioClient(`http://localhost:${serverPort}`, { reconnectionDelay: 0, forceNew: true, ...options })
    client.on('connect', () => { resolve(client) })
  })
}

const settle = async (ms = 200) => { await new Promise((resolve) => setTimeout(resolve, ms)) }

void describe('WebSocket security', () => {
  let token: string
  const clients: Array<ReturnType<typeof ioClient>> = []

  before(async () => {
    const password = crypto.randomUUID()
    await register(app, { email: 'websocket-tester@juice-sh.op', password })
    token = (await login(app, { email: 'websocket-tester@juice-sh.op', password })).token
  })

  afterEach(() => {
    clients.splice(0).forEach(client => client.disconnect())
  })

  void it('anonymous clients cannot mark challenges as solved', async () => {
    const anonymous = await connect()
    clients.push(anonymous)

    anonymous.emit('verifyCloseNotificationsChallenge', [1, 2])
    await settle()

    assert.equal(challenges.closeNotificationsChallenge.solved, false)
  })

  void it('a malformed handshake token is treated as anonymous without crashing the server', async () => {
    challenges.closeNotificationsChallenge.solved = false
    const malformed = await connect({ auth: { token: 'abc.def.ghi' } })
    clients.push(malformed)

    malformed.emit('verifyCloseNotificationsChallenge', [1, 2])
    await settle()

    assert.equal(challenges.closeNotificationsChallenge.solved, false)
    const next = await connect()
    clients.push(next)
    assert.equal(next.connected, true)
  })

  void it('a token cookie alone does not authenticate a socket', async () => {
    challenges.closeNotificationsChallenge.solved = false
    const cookieOnly = await connect({ extraHeaders: { cookie: `token=${token}` } })
    clients.push(cookieOnly)

    cookieOnly.emit('verifyCloseNotificationsChallenge', [1, 2])
    await settle()

    assert.equal(challenges.closeNotificationsChallenge.solved, false)
  })

  void it('a verified token authenticates a socket before the server has seen it over HTTP', async () => {
    challenges.closeNotificationsChallenge.solved = false
    const { data } = security.decode(token) as { data: object }
    const unseenToken = security.authorize({ data: { ...data, reissued: true } })
    assert.equal(security.authenticatedUsers.get(unseenToken), undefined)
    const authenticated = await connect({ auth: { token: unseenToken } })
    clients.push(authenticated)

    authenticated.emit('verifyCloseNotificationsChallenge', [1, 2])
    await settle()

    assert.equal(challenges.closeNotificationsChallenge.solved, true)
  })

  void it('anonymous clients can acknowledge a notification by its challenge key', async () => {
    challengeUtils.solve(challenges.privacyPolicyChallenge)
    await settle()
    assert.ok(notifications.some(({ key }) => key === 'privacyPolicyChallenge'))
    const anonymous = await connect()
    clients.push(anonymous)

    anonymous.emit('notification received', 'privacyPolicyChallenge')
    await settle()

    assert.equal(notifications.some(({ key }) => key === 'privacyPolicyChallenge'), false)
  })

  void it('anonymous clients do not receive challenge flags', async () => {
    const anonymous = await connect()
    clients.push(anonymous)
    const received: Array<{ key: string, flag?: string }> = []
    anonymous.on('challenge solved', (notification: { key: string, flag?: string }) => received.push(notification))

    challengeUtils.solve(challenges.privacyPolicyChallenge)
    await settle()

    const notification = received.find(({ key }) => key === 'privacyPolicyChallenge')
    assert.ok(notification)
    assert.equal(notification.flag, undefined)
  })

  void it('authenticated clients receive challenge flags and can verify challenges', async () => {
    challenges.closeNotificationsChallenge.solved = false
    notifications.splice(0, notifications.length)
    const authenticated = await connect({ auth: { token } })
    clients.push(authenticated)
    const received: Array<{ key: string, flag?: string }> = []
    authenticated.on('challenge solved', (notification: { key: string, flag?: string }) => received.push(notification))

    authenticated.emit('verifyCloseNotificationsChallenge', [1, 2])
    await settle()

    assert.equal(challenges.closeNotificationsChallenge.solved, true)
    assert.equal(typeof received.find(({ key }) => key === 'closeNotificationsChallenge')?.flag, 'string')
  })

  void it('non-text payloads do not crash the server', async () => {
    const authenticated = await connect({ auth: { token } })
    clients.push(authenticated)
    let crashed = false
    const onCrash = () => { crashed = true }
    process.once('uncaughtException', onCrash)

    try {
      authenticated.emit('verifyLocalXssChallenge', { not: 'text' })
      authenticated.emit('verifySvgInjectionChallenge', 42)
      authenticated.emit('notification received', { flag: 'x' })
      await settle()
    } finally {
      process.removeListener('uncaughtException', onCrash)
    }

    assert.equal(crashed, false)
  })

  void it('oversized verification payloads do not block the event loop', async () => {
    const anonymous = await connect()
    const authenticated = await connect({ auth: { token } })
    clients.push(anonymous, authenticated)
    const payload = 'x'.repeat(60000)

    const start = Date.now()
    anonymous.emit('verifySvgInjectionChallenge', payload)
    authenticated.emit('verifySvgInjectionChallenge', payload)
    await settle(50)
    await new Promise((resolve) => setImmediate(resolve))
    const elapsed = Date.now() - start

    assert.ok(elapsed < 1000, `event loop was blocked for ${elapsed} ms`)
  })
})
