/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import * as security from '../../lib/insecurity'
import * as db from '../../data/mongodb'
import { likeProductReviews } from '../../routes/likeProductReviews'
const expect = chai.expect

describe('likeProductReviews', () => {
  let reviewId: string

  beforeEach(async () => {
    reviewId = await db.reviewsCollection.insert({ product: 1, message: 'Concurrency test', author: 'test@juice-sh.op', likesCount: 0, likedBy: [] })
  })

  afterEach(async () => {
    sinon.restore()
    await db.reviewsCollection.remove({ _id: reviewId })
  })

  async function like (email: string) {
    let status = 200
    const req: any = { body: { id: reviewId }, email }
    const res: any = {
      status (code: number) { status = code; return this },
      json: sinon.spy()
    }
    await likeProductReviews()(req, res, () => {})
    return status
  }

  function stubUsers () {
    sinon.stub(security.authenticatedUsers, 'from').callsFake((req: any) => ({ data: { email: req.email } }) as any)
  }

  it('counts concurrent likes of one user only once', async () => {
    stubUsers()

    const statuses = await Promise.all(Array.from({ length: 10 }, async () => await like('mallory@juice-sh.op')))

    expect(statuses.filter(s => s === 200)).to.have.lengthOf(1)
    expect(statuses.filter(s => s === 403)).to.have.lengthOf(9)
    const review = await db.reviewsCollection.findOne({ _id: reviewId })
    expect(review.likesCount).to.equal(1)
    expect(review.likedBy).to.deep.equal(['mallory@juice-sh.op'])
  })

  it('lets a user retry after a failed like', async () => {
    stubUsers()
    const update = db.reviewsCollection.update.bind(db.reviewsCollection)
    sinon.stub(db.reviewsCollection, 'update')
      .onFirstCall().rejects(new Error('write failed'))
      .callsFake(update)

    expect(await like('mallory@juice-sh.op')).to.equal(500)
    expect(await like('mallory@juice-sh.op')).to.equal(200)
    const review = await db.reviewsCollection.findOne({ _id: reviewId })
    expect(review.likesCount).to.equal(1)
    expect(review.likedBy).to.deep.equal(['mallory@juice-sh.op'])
  })

  it('keeps every concurrent like of different users', async () => {
    stubUsers()
    const emails = Array.from({ length: 10 }, (_, i) => `user${i}@juice-sh.op`)

    const statuses = await Promise.all(emails.map(async email => await like(email)))

    expect(statuses).to.deep.equal(Array(10).fill(200))
    const review = await db.reviewsCollection.findOne({ _id: reviewId })
    expect(review.likesCount).to.equal(10)
    expect([...review.likedBy].sort()).to.deep.equal([...emails].sort())
  })
})
