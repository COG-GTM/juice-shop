/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import jwt from 'jsonwebtoken'
import request from 'supertest'
import type { Express } from 'express'
import * as security from '../../lib/insecurity'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express
let authHeader: { Authorization: string, 'content-type': string }

before(async () => {
  const result = await createTestApp()
  app = result.app
  const { token } = await login(app, {
    email: 'bjoern.kimminich@gmail.com',
    password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
  })
  authHeader = { Authorization: `Bearer ${token}`, 'content-type': 'application/json' }
}, { timeout: 60000 })

void describe('/api/Recycles', () => {
  void it('POST new recycle', async () => {
    const res = await request(app)
      .post('/api/Recycles')
      .set(authHeader)
      .send({
        quantity: 200,
        AddressId: '1',
        isPickup: true,
        date: '2017-05-31'
      })
    assert.equal(res.status, 201)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.data.id, 'number')
    assert.equal(typeof res.body.data.createdAt, 'string')
    assert.equal(typeof res.body.data.updatedAt, 'string')
  })

  void it('Will prevent GET all recycles from this endpoint', async () => {
    const res = await request(app)
      .get('/api/Recycles')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.err, 'Sorry, this endpoint is not supported.')
  })

  void it('Will GET the logged-in user’s own recycle from this endpoint', async () => {
    const userToken = authHeader.Authorization.slice('Bearer '.length)
    const user = security.authenticatedUsers.get(userToken)
    assert.ok(user)
    const created = await request(app)
      .post('/api/Recycles')
      .set(authHeader)
      .send({
        UserId: user.data.id,
        quantity: 100,
        AddressId: '1',
        isPickup: false,
        date: '2017-06-01'
      })

    const res = await request(app)
      .get(`/api/Recycles/${created.body.data.id}`)
      .set(authHeader)
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    const items = res.body.data
    assert.ok(Array.isArray(items))
    assert.equal(items.length, 1)
    assert.equal(items[0].id, created.body.data.id)
    for (const item of items) {
      assert.equal(typeof item.id, 'number')
      assert.equal(typeof item.UserId, 'number')
      assert.equal(typeof item.AddressId, 'number')
      assert.equal(typeof item.quantity, 'number')
      assert.equal(typeof item.isPickup, 'boolean')
      assert.ok(item.date !== undefined)
      assert.equal(typeof item.createdAt, 'string')
      assert.equal(typeof item.updatedAt, 'string')
    }
  })

  void it('Will reject an unauthenticated recycle lookup', async () => {
    const res = await request(app)
      .get('/api/Recycles/1')
    assert.equal(res.status, 401)
  })

  void it('Will reject a cached token that fails JWT verification', async () => {
    const userToken = authHeader.Authorization.slice('Bearer '.length)
    const cachedUser = security.authenticatedUsers.get(userToken)
    assert.ok(cachedUser)
    const created = await request(app)
      .post('/api/Recycles')
      .set(authHeader)
      .send({
        UserId: cachedUser.data.id,
        quantity: 50,
        AddressId: '1',
        isPickup: false,
        date: '2017-06-02'
      })
    assert.equal(created.status, 201)

    const ownedRecycle = await request(app)
      .get(`/api/Recycles/${created.body.data.id}`)
      .set(authHeader)
    assert.equal(ownedRecycle.status, 200)
    assert.equal(ownedRecycle.body.data[0].id, created.body.data.id)

    assert.equal(typeof cachedUser.data.id, 'number')
    assert.equal(typeof cachedUser.data.email, 'string')

    const privateKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
    const token = jwt.sign(
      { data: cachedUser.data },
      privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      { algorithm: 'RS256' }
    )
    const previousToken = security.authenticatedUsers.tokenOf(cachedUser.data)
    security.authenticatedUsers.put(token, { data: cachedUser.data })

    const recycleRoute = (app as any)._router.stack.find((layer: any) => layer.route?.path === '/api/Recycles/:id')?.route
    assert.ok(recycleRoute)
    const authMiddleware = recycleRoute.stack[0]
    assert.ok(authMiddleware)
    recycleRoute.stack.shift()

    try {
      const withoutMiddleware = await request(app)
        .get(`/api/Recycles/${created.body.data.id}`)
        .set('Authorization', `Bearer ${token}`)
      assert.equal(withoutMiddleware.status, 200)

      recycleRoute.stack.unshift(authMiddleware)
      const withMiddleware = await request(app)
        .get(`/api/Recycles/${created.body.data.id}`)
        .set('Authorization', `Bearer ${token}`)
      assert.equal(withMiddleware.status, 401)
    } finally {
      if (!recycleRoute.stack.includes(authMiddleware)) recycleRoute.stack.unshift(authMiddleware)
      delete security.authenticatedUsers.tokenMap[token]
      if (previousToken) {
        security.authenticatedUsers.idMap[cachedUser.data.id] = previousToken
      } else {
        delete security.authenticatedUsers.idMap[cachedUser.data.id]
      }
    }
  })

  void it('Will reject an array recycle id', async () => {
    const res = await request(app)
      .get('/api/Recycles/%5B1%2C2%2C3%5D')
      .set(authHeader)
    assert.equal(res.status, 400)
  })

  void it('Will not return another user’s recycle', async () => {
    const res = await request(app)
      .get('/api/Recycles/1')
      .set(authHeader)
    assert.equal(res.status, 200)
    assert.deepEqual(res.body.data, [])
  })

  void it('PUT update existing recycle is forbidden', async () => {
    const res = await request(app)
      .put('/api/Recycles/1')
      .set(authHeader)
      .send({
        quantity: 100000
      })
    assert.equal(res.status, 401)
  })

  void it('DELETE existing recycle is forbidden', async () => {
    const res = await request(app)
      .delete('/api/Recycles/1')
      .set(authHeader)
    assert.equal(res.status, 401)
  })
})
