/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import * as security from '../../lib/insecurity'

let app: Express
const authHeader = { Authorization: 'Bearer ' + security.authorize(), 'content-type': 'application/json' }
const ownerToken = security.authorize({ data: { id: 1 } })
const ownerHeader = { Authorization: 'Bearer ' + ownerToken, 'content-type': 'application/json' }
const otherToken = security.authorize({ data: { id: 3 } })
const otherHeader = { Authorization: 'Bearer ' + otherToken, 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
  security.authenticatedUsers.put(ownerToken, { data: { id: 1 } } as any)
  security.authenticatedUsers.put(otherToken, { data: { id: 3 } } as any)
}, { timeout: 60000 })

void describe('/api/Recycles', () => {
  void it('POST new recycle', async () => {
    const res = await request(app)
      .post('/api/Recycles')
      .set(ownerHeader)
      .send({
        UserId: 3,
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
    assert.equal(res.body.data.UserId, 1)
  })

  void it('POST new recycle without a known session is denied', async () => {
    const res = await request(app)
      .post('/api/Recycles')
      .set(authHeader)
      .send({
        quantity: 200,
        AddressId: '1',
        isPickup: true,
        date: '2017-05-31'
      })
    assert.equal(res.status, 401)
  })

  void it('Will prevent GET all recycles from this endpoint', async () => {
    const res = await request(app)
      .get('/api/Recycles')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.err, 'Sorry, this endpoint is not supported.')
  })

  void it('Will GET own existing recycle from this endpoint', async () => {
    const created = await request(app)
      .post('/api/Recycles')
      .set(ownerHeader)
      .send({
        quantity: 100,
        AddressId: '1',
        isPickup: false,
        date: '2017-06-01'
      })
    const id = created.body.data.id

    const res = await request(app)
      .get(`/api/Recycles/${id}`)
      .set(ownerHeader)
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    const items = res.body.data
    assert.ok(Array.isArray(items))
    assert.equal(items.length, 1)
    for (const item of items) {
      assert.equal(item.id, id)
      assert.equal(item.UserId, 1)
      assert.equal(typeof item.AddressId, 'number')
      assert.equal(typeof item.quantity, 'number')
      assert.equal(typeof item.isPickup, 'boolean')
      assert.ok(item.date !== undefined)
      assert.equal(typeof item.createdAt, 'string')
      assert.equal(typeof item.updatedAt, 'string')
    }
  })

  void it('GET recycle without being logged in is denied', async () => {
    const res = await request(app)
      .get('/api/Recycles/1')
    assert.equal(res.status, 401)
  })

  void it('GET recycle of another user returns no data', async () => {
    const created = await request(app)
      .post('/api/Recycles')
      .set(ownerHeader)
      .send({
        quantity: 50,
        AddressId: '1',
        isPickup: false,
        date: '2017-06-02'
      })
    const res = await request(app)
      .get(`/api/Recycles/${created.body.data.id}`)
      .set(otherHeader)
    assert.equal(res.status, 200)
    assert.deepEqual(res.body.data, [])
  })

  void it('GET recycle with a JSON list or operator as id is rejected', async () => {
    for (const id of ['[1,2,3]', '{"$gt":0}', 'abc']) {
      const res = await request(app)
        .get(`/api/Recycles/${encodeURIComponent(id)}`)
        .set(ownerHeader)
      assert.equal(res.status, 400)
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
