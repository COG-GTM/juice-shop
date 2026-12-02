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
import { challenges } from '../../data/datacache'
import crypto from 'node:crypto'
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

const connect = async (auth?: Record<string, string>, extraHeaders?: Record<string, string>) => {
  return await new Promise<ReturnType<typeof ioClient>>((resolve) => {
    const socket = ioClient(`http://localhost:${serverPort}`, {
      reconnectionDelay: 0,
      forceNew: true,
      auth,
      extraHeaders
    } as any)
    socket.on('connect', () => {
      resolve(socket)
    })
  })
}

const settle = async () => { await new Promise((resolve) => setTimeout(resolve, 200)) }

const xssPayload = '<iframe src="javascript:alert(`xss`)">'

void describe('WebSocket challenge verification events', () => {
  beforeEach(() => {
    challenges.localXssChallenge.solved = false
    challenges.closeNotificationsChallenge.solved = false
  })

  void it('ignores verifyLocalXssChallenge from an unauthenticated socket', async () => {
    const socket = await connect()
    socket.emit('verifyLocalXssChallenge', xssPayload)
    await settle()
    socket.disconnect()
    assert.equal(challenges.localXssChallenge.solved, false)
  })

  void it('ignores verifyCloseNotificationsChallenge from an unauthenticated socket', async () => {
    const socket = await connect()
    socket.emit('verifyCloseNotificationsChallenge', [{}, {}])
    await settle()
    socket.disconnect()
    assert.equal(challenges.closeNotificationsChallenge.solved, false)
  })

  void it('ignores verification events carrying a forged token', async () => {
    const socket = await connect({ token: 'eyJhbGciOiJub25lIn0.eyJkYXRhIjp7ImlkIjoxfX0.' })
    socket.emit('verifyLocalXssChallenge', xssPayload)
    await settle()
    socket.disconnect()
    assert.equal(challenges.localXssChallenge.solved, false)
  })

  void it('ignores verification events carrying an HS256 token signed with the public key', async () => {
    const encode = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
    const unsigned = `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ data: { id: 1 } })}`
    const token = `${unsigned}.${crypto.createHmac('sha256', security.publicKey).update(unsigned).digest('base64url')}`
    const socket = await connect({ token })
    socket.emit('verifyLocalXssChallenge', xssPayload)
    await settle()
    socket.disconnect()
    assert.equal(challenges.localXssChallenge.solved, false)
  })

  void it('ignores verification events carrying an expired token', async () => {
    const socket = await connect({ token: security.authorize({ data: { id: 1 }, exp: Math.floor(Date.now() / 1000) - 60 }) })
    socket.emit('verifyLocalXssChallenge', xssPayload)
    await settle()
    socket.disconnect()
    assert.equal(challenges.localXssChallenge.solved, false)
  })

  void it('ignores verification events with a malformed token cookie without crashing', async () => {
    const socket = await connect(undefined, { Cookie: 'token=%E0%A4%A' })
    socket.emit('verifyLocalXssChallenge', xssPayload)
    await settle()
    socket.disconnect()
    assert.equal(challenges.localXssChallenge.solved, false)
    const authenticated = await connect({ token: security.authorize({ data: { id: 1 } }) })
    authenticated.emit('verifyLocalXssChallenge', xssPayload)
    await settle()
    authenticated.disconnect()
    assert.equal(challenges.localXssChallenge.solved, true)
  })

  void it('accepts verifyLocalXssChallenge with a valid token passed alongside the event', async () => {
    const socket = await connect()
    socket.emit('verifyLocalXssChallenge', xssPayload, security.authorize({ data: { id: 1 } }))
    await settle()
    socket.disconnect()
    assert.equal(challenges.localXssChallenge.solved, true)
  })

  void it('accepts verifyLocalXssChallenge from a socket authenticated via handshake auth', async () => {
    const socket = await connect({ token: security.authorize({ data: { id: 1 } }) })
    socket.emit('verifyLocalXssChallenge', xssPayload)
    await settle()
    socket.disconnect()
    assert.equal(challenges.localXssChallenge.solved, true)
  })

  void it('accepts verifyCloseNotificationsChallenge from a socket authenticated via token cookie', async () => {
    const socket = await connect(undefined, { Cookie: `token=${security.authorize({ data: { id: 1 } })}` })
    socket.emit('verifyCloseNotificationsChallenge', [{}, {}])
    await settle()
    socket.disconnect()
    assert.equal(challenges.closeNotificationsChallenge.solved, true)
  })
})
