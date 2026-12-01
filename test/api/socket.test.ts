/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import type { Express } from 'express'
import * as http from 'http'
import ioClient from 'socket.io-client'
import { createTestApp } from './helpers/setup'
import registerWebsocketEvents from '../../lib/startup/registerWebsocketEvents'
import { challenges, notifications } from '../../data/datacache'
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

type ClientSocket = ReturnType<typeof ioClient>

const connect = async (auth?: Record<string, string>) => {
  return await new Promise<{ socket: ClientSocket, flags: string[] }>((resolve) => {
    const flags: string[] = []
    const socket = ioClient(`http://localhost:${serverPort}`, { reconnectionDelay: 0, forceNew: true, auth } as any)
    socket.on('challenge solved', (notification: any) => { flags.push(notification.flag) })
    socket.on('connect', () => { resolve({ socket, flags }) })
  })
}

const settle = async (ms = 300) => { await new Promise((resolve) => setTimeout(resolve, ms)) }

const addNotification = (flag: string) => {
  notifications.push({ key: 'regressionTest', name: 'Regression Test', challenge: 'Regression Test', flag, hidden: false, isRestore: false })
}

const base64url = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_')

void describe('WebSocket notification acknowledgement', () => {
  void it('acknowledgement by one anonymous client does not remove the notification for other clients', async () => {
    addNotification('regression-flag-anonymous')
    const attacker = await connect()
    attacker.socket.emit('notification received', 'regression-flag-anonymous')
    await settle()
    attacker.socket.disconnect()

    const victim = await connect()
    await settle()
    victim.socket.disconnect()

    assert.ok(notifications.some(({ flag }) => flag === 'regression-flag-anonymous'))
    assert.ok(victim.flags.includes('regression-flag-anonymous'))
  })

  void it('acknowledgement is remembered only for the acknowledging client id', async () => {
    addNotification('regression-flag-client')
    const first = await connect({ clientId: 'a'.repeat(32) })
    first.socket.emit('notification received', 'regression-flag-client')
    await settle()
    first.socket.disconnect()

    const sameClient = await connect({ clientId: 'a'.repeat(32) })
    const otherClient = await connect({ clientId: 'b'.repeat(32) })
    await settle()
    sameClient.socket.disconnect()
    otherClient.socket.disconnect()

    assert.ok(!sameClient.flags.includes('regression-flag-client'))
    assert.ok(otherClient.flags.includes('regression-flag-client'))
  })

  void it('a repeated notification is replayed to a client that acknowledged the original', async () => {
    addNotification('regression-flag-repeat')
    const first = await connect({ clientId: 'c'.repeat(32) })
    first.socket.emit('notification received', 'regression-flag-repeat')
    await settle()
    first.socket.disconnect()

    addNotification('regression-flag-repeat')
    const sameClient = await connect({ clientId: 'c'.repeat(32) })
    await settle()
    sameClient.socket.disconnect()

    assert.deepEqual(sameClient.flags.filter((flag) => flag === 'regression-flag-repeat'), ['regression-flag-repeat'])
  })
})

void describe('WebSocket challenge verification', () => {
  const xssPayload = '<iframe src="javascript:alert(`xss`)">'

  const assertUnsolvedAfter = async (auth?: Record<string, string>) => {
    const { socket } = await connect(auth)
    socket.emit('verifyLocalXssChallenge', xssPayload)
    socket.emit('verifyCloseNotificationsChallenge', [1, 2])
    await settle()
    socket.disconnect()

    assert.equal(challenges.localXssChallenge.solved, false)
    assert.equal(challenges.closeNotificationsChallenge.solved, false)
  }

  void it('anonymous socket cannot solve challenges', async () => {
    await assertUnsolvedAfter()
  })

  void it('socket with an unsigned token cannot solve challenges', async () => {
    await assertUnsolvedAfter({ token: `${base64url({ typ: 'JWT', alg: 'none' })}.${base64url({ data: { id: 1, email: 'admin@juice-sh.op' } })}.` })
  })

  void it('socket with an expired token cannot solve challenges', async () => {
    await assertUnsolvedAfter({ token: security.authorize({ data: { id: 1, email: 'admin@juice-sh.op' }, exp: Math.floor(Date.now() / 1000) - 60 }) })
  })

  void it('socket whose token expires while connected can no longer solve challenges', async () => {
    const exp = Math.floor(Date.now() / 1000) + 2
    const { socket } = await connect({ token: security.authorize({ data: { id: 1, email: 'admin@juice-sh.op' }, exp }) })
    await settle(exp * 1000 - Date.now() + 200)
    socket.emit('verifyLocalXssChallenge', xssPayload)
    socket.emit('verifyCloseNotificationsChallenge', [1, 2])
    await settle()
    socket.disconnect()

    assert.equal(challenges.localXssChallenge.solved, false)
    assert.equal(challenges.closeNotificationsChallenge.solved, false)
  })

  void it('socket with a malformed token is treated as anonymous without crashing the server', async () => {
    const b64 = (value: string) => Buffer.from(value).toString('base64url')
    for (const token of [`${b64('{"alg":"RS256","typ":"JWT"}')}.${b64('{bad')}.x`, `${b64('{"alg":"RS256"}')}.e30.x`, 'a.b.c']) {
      await assertUnsolvedAfter({ token })
    }
    const { socket } = await connect()
    assert.ok(socket.connected)
    socket.disconnect()
  })

  void it('socket authenticated with a valid token can solve challenges', async () => {
    const { socket } = await connect({ token: security.authorize({ data: { id: 1, email: 'admin@juice-sh.op' } }) })
    socket.emit('verifyLocalXssChallenge', xssPayload)
    socket.emit('verifyCloseNotificationsChallenge', [1, 2])
    await settle()
    socket.disconnect()

    assert.equal(challenges.localXssChallenge.solved, true)
    assert.equal(challenges.closeNotificationsChallenge.solved, true)
  })
})
