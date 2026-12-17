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
let jimHeader: { Authorization: string }
let benderHeader: { Authorization: string }
let orderId: string
let jimId: number

before(async () => {
  const result = await createTestApp()
  app = result.app

  const jim = await login(app, { email: 'jim@juice-sh.op', password: 'ncc-1701' })
  jimHeader = { Authorization: 'Bearer ' + jim.token }
  jimId = JSON.parse(Buffer.from(jim.token.split('.')[1], 'base64url').toString()).data.id
  const bender = await login(app, { email: 'bender@juice-sh.op', password: 'OhG0dPlease1nsertLiquor!' })
  benderHeader = { Authorization: 'Bearer ' + bender.token }

  const res = await request(app).post('/rest/basket/2/checkout').set(jimHeader)
  assert.equal(res.status, 200)
  orderId = res.body.orderConfirmation
}, { timeout: 60000 })

void describe('order confirmation PDF', () => {
  void it('is not listed in the public /ftp folder', async () => {
    const res = await request(app).get('/ftp')
    assert.equal(res.status, 200)
    assert.ok(!res.text.includes(`order_${orderId}.pdf`))
  })

  void it('cannot be downloaded from the public /ftp folder', async () => {
    const res = await request(app).get(`/ftp/order_${orderId}.pdf`)
    assert.equal(res.status, 404)
  })

  void it('cannot be downloaded without authentication', async () => {
    const res = await request(app).get(`/rest/order-history/${orderId}/confirmation`)
    assert.equal(res.status, 401)
  })

  void it('can be downloaded by the customer who placed the order', async () => {
    const res = await request(app).get(`/rest/order-history/${orderId}/confirmation`).set(jimHeader)
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/pdf'))
    assert.equal(res.headers['cache-control'], 'no-store')
  })

  void it('cannot be downloaded by another customer', async () => {
    const res = await request(app).get(`/rest/order-history/${orderId}/confirmation`).set(benderHeader)
    assert.equal(res.status, 404)
  })

  void it('rejects order ids that are not in the order id format', async () => {
    const res = await request(app).get(`/rest/order-history/${encodeURIComponent(`x/../../${jimId}/order_${orderId}`)}/confirmation`).set(benderHeader)
    assert.equal(res.status, 404)
  })
})
