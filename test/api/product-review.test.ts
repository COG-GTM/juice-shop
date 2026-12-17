/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import { type Product } from '../../data/types'
import * as security from '../../lib/insecurity'

let app: Express

const authHeader = { Authorization: `Bearer ${security.authorize()}`, 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/products/:id/reviews', () => {
  void it('GET product reviews by product id', async () => {
    const res = await request(app)
      .get('/rest/products/1/reviews')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    const review = res.body.data[0]
    assert.equal(typeof review.product, 'number')
    assert.equal(typeof review.message, 'string')
    assert.equal(typeof review.author, 'string')
  })

  void it('GET product reviews attack by injecting a mongoDB sleep command', async () => {
    const res = await request(app)
      .get('/rest/products/sleep(1)/reviews')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
  })

  // FIXME Turn on when #1960 is resolved
  void it.skip('GET product reviews by alphanumeric non-mongoDB-command product id', async () => {
    const res = await request(app)
      .get('/rest/products/kaboom/reviews')
    assert.equal(res.status, 400)
  })

  void it('PUT single product review can be created', async () => {
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .send({
        message: 'Lorem Ipsum',
        author: 'Anonymous'
      })
    assert.equal(res.status, 201)
    assert.ok(res.headers['content-type']?.includes('application/json'))
  })
})

void describe('/rest/products/reviews', () => {
  let reviewId: string

  before(async () => {
    const res = await request(app)
      .get('/rest/products/1/reviews')
    const response = res.body
    reviewId = response.data[0]._id
  })

  void it('PATCH single product review can be edited', async () => {
    const res = await request(app)
      .patch('/rest/products/reviews')
      .set(authHeader)
      .send({
        id: reviewId,
        message: 'Lorem Ipsum'
      })
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.modified, 'number')
    assert.ok(Array.isArray(res.body.original))
    assert.ok(Array.isArray(res.body.updated))
  })

  void it('PATCH single product review editing need an authenticated user', async () => {
    const res = await request(app)
      .patch('/rest/products/reviews')
      .send({
        id: reviewId,
        message: 'Lorem Ipsum'
      })
    assert.equal(res.status, 401)
  })

  void it('POST non-existing product review cannot be liked', async () => {
    const { token } = await login(app, {
      email: 'bjoern.kimminich@gmail.com',
      password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
    })
    const res = await request(app)
      .post('/rest/products/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({
        id: 'does not exist'
      })
    assert.equal(res.status, 404)
  })

  void it('POST single product review can be liked', async () => {
    const { token } = await login(app, {
      email: 'bjoern.kimminich@gmail.com',
      password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
    })
    const res = await request(app)
      .post('/rest/products/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({
        id: reviewId
      })
    assert.equal(res.status, 200)
  })

  void it('PATCH multiple product review via injection', async () => {
    const totalReviews = config.get<Product[]>('products').reduce((sum: number, { reviews = [] }: any) => sum + reviews.length, 1)

    const res = await request(app)
      .patch('/rest/products/reviews')
      .set(authHeader)
      .send({
        id: { $ne: -1 },
        message: 'trololololololololololololololololololololololololololol'
      })
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.modified, 'number')
    assert.ok(Array.isArray(res.body.original))
    assert.ok(Array.isArray(res.body.updated))
    assert.equal(res.body.modified, totalReviews)
  })
})

void describe('stored review messages', () => {
  const xssPayload = '<iframe src="javascript:alert(`xss`)">'

  async function findReviewByAuthor (author: string) {
    const res = await request(app).get('/rest/products/1/reviews')
    return res.body.data.find((review: { author: string }) => review.author === author)
  }

  void it('PUT product review message is sanitized before it is stored', async () => {
    const author = 'xss-create@juice-sh.op'
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .send({ message: `Nice juice ${xssPayload}`, author })
    assert.equal(res.status, 201)

    const review = await findReviewByAuthor(author)
    assert.ok(review)
    assert.ok(review.message.startsWith('Nice juice'))
    assert.ok(!review.message.includes('<iframe'))
    assert.ok(!review.message.includes('javascript:'))
  })

  void it('PUT product review with a non-string message is rejected', async () => {
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .send({ message: { $gt: '' }, author: 'Anonymous' })
    assert.equal(res.status, 400)
  })

  void it('PUT product review with a null JSON body is rejected', async () => {
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .set('Content-Type', 'application/json')
      .send('null')
    assert.equal(res.status, 400)
  })

  void it('PATCH product review message is sanitized before it is stored', async () => {
    const author = 'xss-update@juice-sh.op'
    await request(app)
      .put('/rest/products/1/reviews')
      .send({ message: 'Harmless', author })
    const { _id: id } = await findReviewByAuthor(author)

    const res = await request(app)
      .patch('/rest/products/reviews')
      .set(authHeader)
      .send({ id, message: `Edited ${xssPayload}` })
    assert.equal(res.status, 200)
    assert.equal(res.body.modified, 1)

    const review = await findReviewByAuthor(author)
    assert.ok(review.message.startsWith('Edited'))
    assert.ok(!review.message.includes('<iframe'))
    assert.ok(!review.message.includes('javascript:'))
  })

  void it('PATCH product review with a non-string message is rejected', async () => {
    const author = 'xss-update-type@juice-sh.op'
    await request(app)
      .put('/rest/products/1/reviews')
      .send({ message: 'Harmless', author })
    const { _id: id } = await findReviewByAuthor(author)

    const res = await request(app)
      .patch('/rest/products/reviews')
      .set(authHeader)
      .send({ id, message: { $gt: '' } })
    assert.equal(res.status, 400)

    const review = await findReviewByAuthor(author)
    assert.equal(review.message, 'Harmless')
  })
})
