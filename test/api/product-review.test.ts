/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import { loadStaticUserData } from '../../data/staticData'
import * as db from '../../data/mongodb'

let app: Express

const domain = config.get<string>('application.domain')
let admin: { email: string, password: string }
let jim: { email: string, password: string }
let bjoern: { email: string, password: string }
const emailPattern = /[^\s@]+@[^\s@]+\.[^\s@]+/

async function bearer (credentials: { email: string, password: string }) {
  const { token } = await login(app, credentials)
  return { Authorization: `Bearer ${token}`, 'content-type': 'application/json' }
}

async function createReview (headers: Record<string, string>, productId: number, message: string) {
  const res = await request(app)
    .put(`/rest/products/${productId}/reviews`)
    .set(headers)
    .send({ message })
  assert.equal(res.status, 201)
  const review = await db.reviewsCollection.findOne({ message })
  assert.ok(review, 'Expected the created review to be stored')
  return review
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  const users = await loadStaticUserData()
  const credentialsOf = (key: string) => {
    const user = users.find(user => user.key === key)
    if (user === undefined) throw new Error(`Unknown static user ${key}`)
    return { email: user.customDomain ? user.email : `${user.email}@${domain}`, password: user.password }
  }
  admin = credentialsOf('admin')
  jim = credentialsOf('jim')
  bjoern = credentialsOf('bjoernGoogle')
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

  void it('GET product reviews rejects an injected mongoDB sleep command', { timeout: 10000 }, async () => {
    const res = await request(app)
      .get('/rest/products/sleep(1)/reviews')
    assert.equal(res.status, 400)
  })

  void it('GET product reviews rejects an injected $where expression', { timeout: 10000 }, async () => {
    const res = await request(app)
      .get(`/rest/products/${encodeURIComponent('1 || true')}/reviews`)
    assert.equal(res.status, 400)
  })

  void it('GET product reviews by alphanumeric non-mongoDB-command product id', { timeout: 10000 }, async () => {
    const res = await request(app)
      .get('/rest/products/kaboom/reviews')
    assert.equal(res.status, 400)
  })

  void it('GET product reviews does not expose the email addresses of reviewers or likers', async () => {
    const res = await request(app)
      .get('/rest/products/1/reviews')
    assert.equal(res.status, 200)
    assert.ok(res.body.data.length > 0)
    for (const review of res.body.data) {
      assert.equal(review.likedBy, undefined)
      assert.ok(!emailPattern.test(review.author), `Expected no email address in author, got ${review.author}`)
    }
  })

  void it('GET product reviews shows a signed-in user their own reviews under their email', async () => {
    const headers = await bearer(jim)
    await createReview(headers, 2, 'Own review shown to its author')
    const res = await request(app)
      .get('/rest/products/2/reviews')
      .set(headers)
    assert.equal(res.status, 200)
    const own = res.body.data.find((review: any) => review.message === 'Own review shown to its author')
    assert.equal(own.author, jim.email)
  })

  void it('PUT single product review can be created by a signed-in user', async () => {
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .set(await bearer(jim))
      .send({ message: 'Lorem Ipsum' })
    assert.equal(res.status, 201)
    assert.ok(res.headers['content-type']?.includes('application/json'))
  })

  void it('PUT product review requires an authenticated user', async () => {
    const res = await request(app)
      .put('/rest/products/1/reviews')
      .send({ message: 'Anonymous review', author: 'Anonymous' })
    assert.equal(res.status, 401)
  })

  void it('PUT product review is stored under the signed-in user, not the author in the request', async () => {
    const review = await createReview(await bearer(jim), 3, 'Review with forged author')
    assert.equal(review.author, jim.email)
  })

  void it('PUT product review ignores a forged author field', async () => {
    const res = await request(app)
      .put('/rest/products/3/reviews')
      .set(await bearer(jim))
      .send({ message: 'Forged author attempt', author: admin.email })
    assert.equal(res.status, 201)
    const review = await db.reviewsCollection.findOne({ message: 'Forged author attempt' })
    assert.equal(review.author, jim.email)
  })

  void it('PUT product review strips HTML from the stored message', async () => {
    const res = await request(app)
      .put('/rest/products/3/reviews')
      .set(await bearer(jim))
      .send({ message: 'Nice<iframe src="javascript:alert(`xss`)"></iframe><script>alert(1)</script>' })
    assert.equal(res.status, 201)
    const review = await db.reviewsCollection.findOne({ message: 'Nice' })
    assert.ok(review, 'Expected the sanitized review to be stored')
  })

  void it('PUT product review rejects a non-string message', async () => {
    const res = await request(app)
      .put('/rest/products/3/reviews')
      .set(await bearer(jim))
      .send({ message: { $gt: '' } })
    assert.equal(res.status, 400)
  })

  void it('PUT product review does not return internal error details', async () => {
    const headers = await bearer(jim)
    const insert = mock.method(db.reviewsCollection, 'insert', async () => { throw new Error('internal storage failure at /var/lib/reviews.db') })
    try {
      const res = await request(app)
        .put('/rest/products/1/reviews')
        .set(headers)
        .send({ message: 'Will fail' })
      assert.equal(res.status, 500)
      assert.ok(!JSON.stringify(res.body).includes('internal storage failure'))
      assert.ok(!res.text.includes('/var/lib/reviews.db'))
    } finally {
      insert.mock.restore()
    }
  })
})

void describe('/rest/products/reviews', () => {
  let reviewId: string

  before(async () => {
    const res = await request(app)
      .get('/rest/products/1/reviews')
    reviewId = res.body.data[0]._id
  })

  void it('PATCH single product review can be edited by its author', async () => {
    const headers = await bearer(jim)
    const review = await createReview(headers, 4, 'Review to be edited')
    const res = await request(app)
      .patch('/rest/products/reviews')
      .set(headers)
      .send({ id: review._id, message: 'Edited review' })
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.deepEqual(res.body, { modified: 1 })
    assert.equal((await db.reviewsCollection.findOne({ _id: review._id })).message, 'Edited review')
  })

  void it('PATCH single product review editing need an authenticated user', async () => {
    const res = await request(app)
      .patch('/rest/products/reviews')
      .send({ id: reviewId, message: 'Lorem Ipsum' })
    assert.equal(res.status, 401)
  })

  void it('review routes answer a null JSON body with 400 and no stack trace', async () => {
    const headers = await bearer(jim)
    const calls = [
      request(app).put('/rest/products/1/reviews'),
      request(app).patch('/rest/products/reviews'),
      request(app).post('/rest/products/reviews')
    ]
    for (const call of calls) {
      const res = await call.set(headers).set('Content-Type', 'application/json').send('null')
      assert.equal(res.status, 400)
      assert.doesNotMatch(res.text, /\bat .+\.ts:\d+/)
    }
  })

  void it('PATCH product review of another user is rejected', async () => {
    const review = await createReview(await bearer(admin), 4, 'Admin review not editable by others')
    const res = await request(app)
      .patch('/rest/products/reviews')
      .set(await bearer(jim))
      .send({ id: review._id, message: 'Forged edit' })
    assert.equal(res.status, 403)
    assert.equal((await db.reviewsCollection.findOne({ _id: review._id })).message, 'Admin review not editable by others')
  })

  void it('PATCH multiple product reviews via operator injection is rejected', async () => {
    const res = await request(app)
      .patch('/rest/products/reviews')
      .set(await bearer(admin))
      .send({ id: { $ne: -1 }, message: 'trololololololololololololololololololololololololololol' })
    assert.equal(res.status, 400)
    const tampered = await db.reviewsCollection.find({ message: 'trololololololololololololololololololololololololololol' })
    assert.equal(tampered.length, 0)
  })

  void it('PATCH product review strips HTML from the stored message', async () => {
    const headers = await bearer(jim)
    const review = await createReview(headers, 4, 'Review to be edited with HTML')
    const res = await request(app)
      .patch('/rest/products/reviews')
      .set(headers)
      .send({ id: review._id, message: 'Edited<script>alert(1)</script>' })
    assert.equal(res.status, 200)
    assert.equal((await db.reviewsCollection.findOne({ _id: review._id })).message, 'Edited')
  })

  void it('POST non-existing product review cannot be liked', async () => {
    const res = await request(app)
      .post('/rest/products/reviews')
      .set(await bearer(jim))
      .send({ id: 'does not exist' })
    assert.equal(res.status, 404)
  })

  void it('POST single product review can be liked', async () => {
    const res = await request(app)
      .post('/rest/products/reviews')
      .set(await bearer(bjoern))
      .send({ id: reviewId })
    assert.equal(res.status, 200)
  })

  void it('POST product review like does not return review authors or likers', async () => {
    const review = await createReview(await bearer(admin), 5, 'Review liked for response check')
    const res = await request(app)
      .post('/rest/products/reviews')
      .set(await bearer(jim))
      .send({ id: review._id })
    assert.equal(res.status, 200)
    assert.deepEqual(res.body, { modified: 1 })
  })

  void it('POST product review like rejects an operator object as id', async () => {
    const headers = await bearer(jim)
    const before = await db.reviewsCollection.find({})
    const res = await request(app)
      .post('/rest/products/reviews')
      .set(headers)
      .send({ id: { $ne: -1 } })
    assert.equal(res.status, 400)
    const after = await db.reviewsCollection.find({})
    assert.deepEqual(after.map((r: any) => r.likesCount), before.map((r: any) => r.likesCount))
  })

  void it('POST concurrent likes by the same user count only once', async () => {
    const review = await createReview(await bearer(admin), 5, 'Review liked concurrently')
    const headers = await bearer(jim)
    const responses = await Promise.all([1, 2, 3].map(async () =>
      await request(app).post('/rest/products/reviews').set(headers).send({ id: review._id })
    ))
    assert.equal(responses.filter(res => res.status === 200).length, 1)
    const liked = await db.reviewsCollection.findOne({ _id: review._id })
    assert.equal(liked.likesCount, 1)
    assert.deepEqual(liked.likedBy, [jim.email])
  })

  void it('POST product review cannot be liked twice by the same user', async () => {
    const review = await createReview(await bearer(admin), 5, 'Review liked twice')
    const headers = await bearer(jim)
    const first = await request(app).post('/rest/products/reviews').set(headers).send({ id: review._id })
    assert.equal(first.status, 200)
    const second = await request(app).post('/rest/products/reviews').set(headers).send({ id: review._id })
    assert.equal(second.status, 403)
  })
})
