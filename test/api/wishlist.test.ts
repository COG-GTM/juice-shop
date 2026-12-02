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
let authHeader: { Authorization: string, 'content-type': string }
let benderAuthHeader: { Authorization: string, 'content-type': string }

before(
  async () => {
    const result = await createTestApp()
    app = result.app

    const { token } = await login(app, {
      email: 'jim@juice-sh.op',
      password: 'ncc-1701'
    })
    authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const bender = await login(app, {
      email: 'bender@juice-sh.op',
      password: 'OhG0dPlease1nsertLiquor!'
    })
    benderAuthHeader = { Authorization: 'Bearer ' + bender.token, 'content-type': 'application/json' }
  },
  { timeout: 60000 }
)

void describe('/api/wishlist', () => {
  void it('GET wishlist is forbidden via public API', async () => {
    const res = await request(app).get('/api/wishlist')
    assert.equal(res.status, 401)
  })

  void it('POST wishlist item is forbidden via public API', async () => {
    const res = await request(app).post('/api/wishlist').send({ ProductId: 1 })
    assert.equal(res.status, 401)
  })

  void it('DELETE wishlist item is forbidden via public API', async () => {
    const res = await request(app).delete('/api/wishlist/1')
    assert.equal(res.status, 401)
  })

  void it('GET seeded wishlist item for a user', async () => {
    const res = await request(app).get('/api/wishlist').set(benderAuthHeader)
    assert.equal(res.status, 200)
    assert.equal(res.body.data.length, 1)
    assert.notEqual(res.body.data[0].Product, null)
    assert.equal(res.body.data[0].Product.id, res.body.data[0].ProductId)
  })

  void it('GET wishlist translates product name and description to the request locale', async () => {
    const res = await request(app).get('/api/wishlist').set(benderAuthHeader).set('Cookie', 'language=de_DE')
    assert.equal(res.status, 200)
    const product = await request(app).get(`/api/Products/${res.body.data[0].ProductId}`).set('Cookie', 'language=de_DE')
    assert.equal(res.body.data[0].Product.name, product.body.data.name)
    assert.equal(res.body.data[0].Product.description, product.body.data.description)
    assert.equal(res.body.data[0].Product.name, 'Apfelsaft (1000ml)')
  })

  void it('GET empty wishlist does not leak other users items', async () => {
    const res = await request(app).get('/api/wishlist').set(authHeader)
    assert.equal(res.status, 200)
    assert.deepEqual(res.body.data, [])
  })

  void it('POST without valid ProductId is rejected', async () => {
    const res = await request(app).post('/api/wishlist').set(authHeader).send({ ProductId: 'abc' })
    assert.equal(res.status, 400)
  })

  void it('POST with non-primitive ProductId is rejected without error', async () => {
    const res = await request(app).post('/api/wishlist').set(authHeader).send({ ProductId: { toString: 1, valueOf: 1 } })
    assert.equal(res.status, 400)
  })

  void it('POST non-existing product is rejected', async () => {
    const res = await request(app).post('/api/wishlist').set(authHeader).send({ ProductId: 99999 })
    assert.equal(res.status, 404)
  })

  void it('POST add, GET list and DELETE remove a wishlist item', async () => {
    const addRes = await request(app).post('/api/wishlist').set(authHeader).send({ ProductId: 2 })
    assert.equal(addRes.status, 201)
    assert.equal(addRes.body.data.ProductId, 2)
    const itemId = addRes.body.data.id

    const duplicateRes = await request(app).post('/api/wishlist').set(authHeader).send({ ProductId: 2 })
    assert.equal(duplicateRes.status, 409)

    const listRes = await request(app).get('/api/wishlist').set(authHeader)
    assert.equal(listRes.status, 200)
    assert.equal(listRes.body.data.length, 1)
    assert.equal(listRes.body.data[0].id, itemId)
    assert.equal(listRes.body.data[0].Product.id, 2)

    const delRes = await request(app).delete('/api/wishlist/' + itemId).set(authHeader)
    assert.equal(delRes.status, 200)

    const emptyRes = await request(app).get('/api/wishlist').set(authHeader)
    assert.deepEqual(emptyRes.body.data, [])
  })

  void it('DELETE wishlist item of another user is rejected', async () => {
    const res = await request(app).delete('/api/wishlist/1').set(authHeader)
    assert.equal(res.status, 404)

    const benderRes = await request(app).get('/api/wishlist').set(benderAuthHeader)
    assert.equal(benderRes.body.data.length, 1)
  })
})
