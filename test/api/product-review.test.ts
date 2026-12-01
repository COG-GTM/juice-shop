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
import { loadStaticUserData } from '../../data/staticData'

let app: Express

const authHeader = { Authorization: `Bearer ${security.authorize()}`, 'content-type': 'application/json' }

async function seededCredentials (key: string) {
  const user = (await loadStaticUserData()).find((u) => u.key === key)
  assert.ok(user)
  return { email: user.customDomain ? user.email : `${user.email}@${config.get<string>('application.domain')}`, password: user.password }
}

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
    const { token } = await login(app, await seededCredentials('jim'))
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({
        message: 'Lorem Ipsum'
      })
    assert.equal(res.status, 201)
    assert.ok(res.headers['content-type']?.includes('application/json'))
  })

  void it('PUT product review is rejected without authentication', async () => {
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .send({
        message: 'Anonymous spoofed review',
        author: 'admin@juice-sh.op'
      })
    assert.equal(res.status, 401)

    const reviews = await request(app).get('/rest/products/1/reviews')
    assert.ok(!reviews.body.data.some(({ message }: { message: string }) => message === 'Anonymous spoofed review'))
  })

  void it('PUT product review author is taken from the authenticated user, not the request body', async () => {
    const { token } = await login(app, await seededCredentials('bjoernGoogle'))
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({
        message: 'Authenticated spoof attempt',
        author: 'admin@juice-sh.op'
      })
    assert.equal(res.status, 201)

    const reviews = await request(app).get('/rest/products/1/reviews')
    const created = reviews.body.data.find(({ message }: { message: string }) => message === 'Authenticated spoof attempt')
    assert.equal(created.author, 'bjoern.kimminich@gmail.com')
  })

  void it('PUT product review is rejected for a non-numeric product id', async () => {
    const { token } = await login(app, await seededCredentials('jim'))
    const res = await request(app)
      .put('/rest/products/1%20or%201/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({ message: 'Bad product id' })
    assert.equal(res.status, 400)
  })

  void it('PUT product review is rejected for a product id beyond the safe integer range', async () => {
    const { token } = await login(app, await seededCredentials('jim'))
    const res = await request(app)
      .put(`/rest/products/${'9'.repeat(400)}/reviews`)
      .set({ Authorization: `Bearer ${token}` })
      .send({ message: 'Oversized product id' })
    assert.equal(res.status, 400)
  })

  void it('PUT product review is rejected for a product that does not exist', async () => {
    const { token } = await login(app, await seededCredentials('jim'))
    const res = await request(app)
      .put('/rest/products/999999/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({ message: 'Review for a ghost product' })
    assert.equal(res.status, 404)

    const reviews = await request(app).get('/rest/products/999999/reviews')
    assert.ok(!reviews.body.data.some(({ message }: { message: string }) => message === 'Review for a ghost product'))
  })

  void it('PUT product review is rejected when the message is missing, not a string or too long', async () => {
    const { token } = await login(app, await seededCredentials('jim'))
    for (const message of [undefined, '', { $gt: '' }, 'x'.repeat(161)]) {
      const res = await request(app)
        .put('/rest/products/1/reviews')
        .set({ Authorization: `Bearer ${token}` })
        .send({ message })
      assert.equal(res.status, 400)
    }
  })

  void it('PUT product review creation is rate limited per user', async () => {
    const { token } = await login(app, await seededCredentials('rapper'))
    const statuses: number[] = []
    for (let i = 0; i < 11; i++) {
      const res = await request(app)
        .put('/rest/products/1/reviews')
        .set({ Authorization: `Bearer ${token}` })
        .send({ message: '' })
      statuses.push(res.status)
    }
    assert.deepEqual(statuses.slice(0, 10), Array(10).fill(400))
    assert.equal(statuses[10], 429)

    const { token: otherToken } = await login(app, await seededCredentials('bender'))
    const other = await request(app)
      .put('/rest/products/1/reviews')
      .set({ Authorization: `Bearer ${otherToken}` })
      .send({ message: '' })
    assert.equal(other.status, 400)
  })

  void it('PUT product review sessionless requests cannot spend a user\'s quota via X-Forwarded-For', async () => {
    const credentials = await seededCredentials('amy')
    const sessionless = security.authorize({ data: { id: 1, email: 'jwt.only@juice-sh.op' } } as any)
    for (let i = 0; i < 11; i++) {
      const res = await request(app)
        .put('/rest/products/1/reviews')
        .set({ Authorization: `Bearer ${sessionless}`, 'X-Forwarded-For': credentials.email })
        .send({ message: '' })
      assert.equal(res.status, 401)
    }

    const { token } = await login(app, credentials)
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({ message: '' })
    assert.equal(res.status, 400)
  })

  void it('PUT product review is rejected for a valid token without a login session', async () => {
    const token = security.authorize({ data: { id: 1, email: 'jwt.only@juice-sh.op' } } as any)
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .set({ Authorization: `Bearer ${token}` })
      .send({
        message: 'Token-only review',
        author: 'admin@juice-sh.op'
      })
    assert.equal(res.status, 401)

    const reviews = await request(app).get('/rest/products/1/reviews')
    assert.ok(!reviews.body.data.some(({ message }: { message: string }) => message === 'Token-only review'))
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
    const reviewsCreatedByTests = 2
    const totalReviews = config.get<Product[]>('products').reduce((sum: number, { reviews = [] }: any) => sum + reviews.length, reviewsCreatedByTests)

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
