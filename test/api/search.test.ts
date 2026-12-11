/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import type { Product as ProductConfig } from '../../lib/config.types'
import { createTestApp } from './helpers/setup'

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

  async function assertNoResults (query: string) {
    const res = await request(app)
      .get(`/rest/products/search?q=${encodeURIComponent(query)}`)
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.deepEqual(res.body.data, [])
  }

  void it('GET product search treats SQL syntax in the query as literal text', async () => {
    await assertNoResults("';")
    await assertNoResults("'))--")
  })

  void it('GET product search does not allow UNION SELECT with Users table', async () => {
    await assertNoResults("' union select id,email,password from users--")
    await assertNoResults("') union select id,email,password from users--")
    await assertNoResults("')) union select * from users--")
    await assertNoResults("')) union select '1','2','3','4','5','6','7','8','9' from users--")
    await assertNoResults("')) union select id,'2','3',email,password,'6','7','8','9' from users--")
  })

  void it('GET product search does not allow UNION SELECT with sqlite_master table', async () => {
    await assertNoResults("')) union select sql,'2','3','4','5','6','7','8','9' from sqlite_master--")
  })

  void it('GET product search cannot select logically deleted christmas special by default', async () => {
    await assertNoResults('seasonal special offer')
  })

  void it('GET product search cannot select logically deleted products by commenting out the remainder of where clause', async () => {
    await assertNoResults("seasonal special offer'))--")
    await assertNoResults(`${christmasProduct.name}'))--`)
    await assertNoResults(`${pastebinLeakProduct.name}'))--`)
  })

  void it('GET product search matches products whose name contains the query', async () => {
    const res = await request(app)
      .get('/rest/products/search?q=juice')
    assert.equal(res.status, 200)
    assert.ok(res.body.data.length > 1)
    assert.ok(res.body.data.every((product: any) => /juice/i.test(product.name) || /juice/i.test(product.description)))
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
