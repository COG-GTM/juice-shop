/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express
let authHeader: Record<string, string>
let addressId: number

before(async () => {
  const result = await createTestApp()
  app = result.app
  const { token } = await login(app, { email: 'jim@juice-sh.op', password: 'ncc-1701' })
  authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
  const addresses = await request(app).get('/api/Addresss').set(authHeader)
  addressId = addresses.body.data[0].id
}, { timeout: 60000 })

void describe('/api/Recycles', () => {
  void it('POST new recycle', async () => {
    const res = await request(app)
      .post('/api/Recycles')
      .set(authHeader)
      .send({
        quantity: 200,
        AddressId: addressId,
        isPickup: true,
        date: '2017-05-31'
      })
    assert.equal(res.status, 201)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.data.id, 'number')
    assert.equal(typeof res.body.data.createdAt, 'string')
    assert.equal(typeof res.body.data.updatedAt, 'string')
  })

  void it('POST new recycle with address of another user is forbidden', async () => {
    const otherUser = await login(app, { email: 'bender@juice-sh.op', password: 'OhG0dPlease1nsertLiquor!' })
    const otherAddresses = await request(app)
      .get('/api/Addresss')
      .set({ Authorization: 'Bearer ' + otherUser.token })
    const res = await request(app)
      .post('/api/Recycles')
      .set(authHeader)
      .send({
        quantity: 50,
        AddressId: otherAddresses.body.data[0].id,
        isPickup: true,
        date: '2017-05-31'
      })
    assert.equal(res.status, 403)
  })

  void it('POST new recycle is stored for the authenticated user regardless of passed user ID', async () => {
    const res = await request(app)
      .post('/api/Recycles')
      .set(authHeader)
      .send({
        quantity: 50,
        AddressId: addressId,
        isPickup: true,
        date: '2017-05-31',
        UserId: 1
      })
    assert.equal(res.status, 201)
    assert.equal(res.body.data.UserId, 2)
  })

  void it('Will prevent GET all recycles from this endpoint', async () => {
    const res = await request(app)
      .get('/api/Recycles')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.err, 'Sorry, this endpoint is not supported.')
  })

  void it('GET recycle by id requires authentication', async () => {
    const res = await request(app)
      .get('/api/Recycles/1')
    assert.equal(res.status, 401)
  })

  void it('GET recycle of another user returns no rows', async () => {
    const { token } = await login(app, { email: 'bender@juice-sh.op', password: 'OhG0dPlease1nsertLiquor!' })
    const res = await request(app)
      .get('/api/Recycles/1')
      .set({ Authorization: 'Bearer ' + token })
    assert.equal(res.status, 200)
    assert.deepEqual(res.body.data, [])
  })

  void it('Will GET existing recycle from this endpoint', async () => {
    const created = await request(app)
      .post('/api/Recycles')
      .set(authHeader)
      .send({
        quantity: 100,
        AddressId: addressId,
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
