/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import * as security from '../../lib/insecurity'
import config from 'config'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import { UserModel } from '../../models/user'

let app: Express
const authHeader = { Authorization: `Bearer ${security.authorize({ data: { email: 'admin@juice-sh.op' } })}`, 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/user/authentication-details', () => {
  void it('GET all users with password replaced by asterisks', async () => {
    const res = await request(app)
      .get('/rest/user/authentication-details')
      .set(authHeader)

    assert.equal(res.status, 200)
    const userWithAsterisks = res.body.data.find((user: any) => user.password === '********************************')
    assert.ok(userWithAsterisks, 'Expected at least one user with password replaced by asterisks')
  })

  void it('GET returns lastLoginTime for users with active sessions', async () => {
    await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .get('/rest/user/authentication-details')
      .set(authHeader)

    assert.equal(res.status, 200)

    const jim = res.body.data.find((user: any) => user.email.startsWith('jim@'))
    assert.ok(jim, 'Expected to find jim in the user list')
    assert.equal(typeof jim.lastLoginTime, 'number')
  })
  void it('GET ignores session tokens that fail signature verification', async () => {
    const email = `bender@${config.get<string>('application.domain')}`
    const benderUser = await UserModel.findOne({ where: { email } })
    assert.ok(benderUser, 'Expected bender to be seeded')
    const encode = (part: object) => Buffer.from(JSON.stringify(part)).toString('base64url')
    const forgedToken = `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode({ data: { id: benderUser.id, email }, iat: Math.floor(Date.now() / 1000) })}.forged-signature`
    security.authenticatedUsers.put(forgedToken, { data: { id: benderUser.id, email } } as any)
    assert.equal(security.authenticatedUsers.tokenOf(benderUser), forgedToken)

    const res = await request(app)
      .get('/rest/user/authentication-details')
      .set(authHeader)

    assert.equal(res.status, 200)

    const bender = res.body.data.find((user: any) => user.email.startsWith('bender@'))
    assert.ok(bender, 'Expected to find bender in the user list')
    assert.equal(bender.lastLoginTime, null)
  })
})
