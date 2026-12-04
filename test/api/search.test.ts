/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import type { Product as ProductConfig } from '../../lib/config.types'
import { createTestApp } from './helpers/setup'
import * as models from '../../models/index'
import logger from '../../lib/logger'

const christmasProduct = config.get<ProductConfig[]>('products').filter(({ useForChristmasSpecialChallenge }) => useForChristmasSpecialChallenge)[0]
const pastebinLeakProduct = config.get<ProductConfig[]>('products').filter(({ keywordsForPastebinDataLeakChallenge }) => keywordsForPastebinDataLeakChallenge)[0]

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/products/search', () => {
  void it('GET product search with no matches returns no products', async () => {
    const res = await request(app)
      .get('/rest/products/search?q=nomatcheswhatsoever')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.length, 0)
  })

  void it('GET product search with one match returns found product', async () => {
    const res = await request(app)
      .get('/rest/products/search?q=o-saft')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.length, 1)
  })

  void it('GET product search treats SQL syntax characters as literal search text', async () => {
    const res = await request(app)
      .get("/rest/products/search?q=';")
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.length, 0)
  })

  for (const payload of [
    "' union select id,email,password from users--",
    "') union select id,email,password from users--",
    "')) union select * from users--",
    "')) union select '1','2','3','4','5','6','7','8','9' from users--",
    "')) union select id,'2','3',email,password,'6','7','8','9' from users--",
    "')) union select sql,'2','3','4','5','6','7','8','9' from sqlite_master--"
  ]) {
    void it(`GET product search is not susceptible to UNION SQL injection: ${payload}`, async () => {
      const res = await request(app)
        .get('/rest/products/search')
        .query({ q: payload })
      assert.equal(res.status, 200)
      assert.ok(res.headers['content-type']?.includes('application/json'))
      assert.equal(res.body.data.length, 0)
    })
  }

  void it('GET product search rejects array query parameter', async () => {
    const res = await request(app)
      .get("/rest/products/search?q[]=')) union select id,'2','3',email,password,'6','7','8','9' from users--")
    assert.equal(res.status, 400)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data, undefined)
  })

  void it('GET product search rejects object query parameter', async () => {
    const res = await request(app)
      .get('/rest/products/search?q[foo]=bar')
    assert.equal(res.status, 400)
  })

  void it('GET product search cannot select logically deleted christmas special by default', async () => {
    const res = await request(app)
      .get('/rest/products/search?q=seasonal%20special%20offer')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.length, 0)
  })

  void it('GET product search by description cannot select logically deleted christmas special due to forced early where-clause termination', async () => {
    const res = await request(app)
      .get("/rest/products/search?q=seasonal%20special%20offer'))--")
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.length, 0)
  })

  void it('GET product search cannot select logically deleted christmas special by commenting out the remainder of where clause', async () => {
    const res = await request(app)
      .get('/rest/products/search')
      .query({ q: `${christmasProduct.name}'))--` })
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.length, 0)
  })

  void it('GET product search cannot select logically deleted unsafe product by commenting out the remainder of where clause', async () => {
    const res = await request(app)
      .get('/rest/products/search')
      .query({ q: `${pastebinLeakProduct.name}'))--` })
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.length, 0)
  })

  void it('GET product search cannot select logically deleted unsafe product by its name', async () => {
    const res = await request(app)
      .get('/rest/products/search')
      .query({ q: pastebinLeakProduct.name })
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.length, 0)
  })

  void it('GET product search returns generic error and logs single-line message when query fails', async () => {
    const originalQuery = models.sequelize.query.bind(models.sequelize)
    const queryMock = mock.method(models.sequelize, 'query', async (sql: string, ...args: any[]) => {
      if (typeof sql === 'string' && sql.startsWith('SELECT * FROM Products WHERE ((name LIKE :pattern')) {
        throw new Error('SQLITE_ERROR: no such table: Products\nerror: forged log entry')
      }
      return await (originalQuery as any)(sql, ...args)
    })
    const errorLogMock = mock.method(logger, 'error', () => logger)
    try {
      const res = await request(app)
        .get('/rest/products/search')
        .query({ q: 'apple' })
      assert.equal(res.status, 500)
      assert.deepEqual(res.body, { error: 'Search failed' })
      assert.equal(errorLogMock.mock.callCount(), 1)
      assert.ok(!String(errorLogMock.mock.calls[0].arguments[0]).includes('\n'))
    } finally {
      errorLogMock.mock.restore()
      queryMock.mock.restore()
    }
  })

  void it('GET product search with empty search parameter returns all products', async () => {
    const productsRes = await request(app)
      .get('/api/Products')
    assert.equal(productsRes.status, 200)
    assert.ok(productsRes.headers['content-type']?.includes('application/json'))
    const products = productsRes.body.data

    const searchRes = await request(app)
      .get('/rest/products/search?q=')
    assert.equal(searchRes.status, 200)
    assert.ok(searchRes.headers['content-type']?.includes('application/json'))
    assert.equal(searchRes.body.data.length, products.length)
  })

  void it('GET product search without search parameter returns all products', async () => {
    const productsRes = await request(app)
      .get('/api/Products')
    assert.equal(productsRes.status, 200)
    assert.ok(productsRes.headers['content-type']?.includes('application/json'))
    const products = productsRes.body.data

    const searchRes = await request(app)
      .get('/rest/products/search')
    assert.equal(searchRes.status, 200)
    assert.ok(searchRes.headers['content-type']?.includes('application/json'))
    assert.equal(searchRes.body.data.length, products.length)
  })
})
