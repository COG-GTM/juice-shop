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
const svgPayload = '../../../redirect?to=https://placecats.com/g/200/100?x=https://github.com/juice-shop/juice-shop'

void describe('WebSocket challenge verification events', () => {
  beforeEach(() => {
    challenges.localXssChallenge.solved = false
    challenges.closeNotificationsChallenge.solved = false
    challenges.svgInjectionChallenge.solved = false
  })

  const validToken = () => security.authorize({ data: { id: 1 } })
  const encode = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')

  const solvedAfterEmit = async (challenge: { solved: boolean }, event: string, data: unknown, token?: unknown, auth?: Record<string, string>, extraHeaders?: Record<string, string>) => {
    const socket = await connect(auth, extraHeaders)
    if (token === undefined) {
      socket.emit(event, data)
    } else {
      socket.emit(event, data, token)
    }
    await settle()
    socket.disconnect()
    return challenge.solved
  }

  void it('ignores verifyLocalXssChallenge without a token', async () => {
    assert.equal(await solvedAfterEmit(challenges.localXssChallenge, 'verifyLocalXssChallenge', xssPayload), false)
  })

  void it('ignores verifyLocalXssChallenge with a null token', async () => {
    assert.equal(await solvedAfterEmit(challenges.localXssChallenge, 'verifyLocalXssChallenge', xssPayload, null), false)
  })

  void it('ignores verifyCloseNotificationsChallenge without a token', async () => {
    assert.equal(await solvedAfterEmit(challenges.closeNotificationsChallenge, 'verifyCloseNotificationsChallenge', [{}, {}]), false)
  })

  void it('ignores verifySvgInjectionChallenge without a token', async () => {
    assert.equal(await solvedAfterEmit(challenges.svgInjectionChallenge, 'verifySvgInjectionChallenge', svgPayload), false)
  })

  void it('ignores a valid token sent only in the handshake or cookie', async () => {
    assert.equal(await solvedAfterEmit(challenges.localXssChallenge, 'verifyLocalXssChallenge', xssPayload, null, { token: validToken() }), false)
    assert.equal(await solvedAfterEmit(challenges.localXssChallenge, 'verifyLocalXssChallenge', xssPayload, undefined, undefined, { Cookie: `token=${validToken()}` }), false)
  })

  void it('ignores an unsigned alg:none token', async () => {
    assert.equal(await solvedAfterEmit(challenges.localXssChallenge, 'verifyLocalXssChallenge', xssPayload, 'eyJhbGciOiJub25lIn0.eyJkYXRhIjp7ImlkIjoxfX0.'), false)
  })

  void it('ignores an HS256 token signed with the public key', async () => {
    const unsigned = `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ data: { id: 1 } })}`
    const token = `${unsigned}.${crypto.createHmac('sha256', security.publicKey).update(unsigned).digest('base64url')}`
    assert.equal(await solvedAfterEmit(challenges.localXssChallenge, 'verifyLocalXssChallenge', xssPayload, token), false)
  })

  void it('ignores an expired token', async () => {
    const token = security.authorize({ data: { id: 1 }, exp: Math.floor(Date.now() / 1000) - 60 })
    assert.equal(await solvedAfterEmit(challenges.localXssChallenge, 'verifyLocalXssChallenge', xssPayload, token), false)
  })

  void it('ignores a malformed token without breaking later verification', async () => {
    assert.equal(await solvedAfterEmit(challenges.localXssChallenge, 'verifyLocalXssChallenge', xssPayload, '%%%.@@@.!!!'), false)
    assert.equal(await solvedAfterEmit(challenges.localXssChallenge, 'verifyLocalXssChallenge', xssPayload, validToken()), true)
  })

  void it('accepts verifyLocalXssChallenge with a valid token', async () => {
    assert.equal(await solvedAfterEmit(challenges.localXssChallenge, 'verifyLocalXssChallenge', xssPayload, validToken()), true)
  })

  void it('accepts verifySvgInjectionChallenge with a valid token', async () => {
    assert.equal(await solvedAfterEmit(challenges.svgInjectionChallenge, 'verifySvgInjectionChallenge', svgPayload, validToken()), true)
  })

  void it('accepts verifyCloseNotificationsChallenge with a valid token', async () => {
    assert.equal(await solvedAfterEmit(challenges.closeNotificationsChallenge, 'verifyCloseNotificationsChallenge', [{}, {}], validToken()), true)
  })
})
