/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import chai from 'chai'
import * as db from '../../data/mongodb'
const expect = chai.expect

async function expectRejection (promise: Promise<unknown>) {
  let error: unknown
  try {
    await promise
  } catch (err) {
    error = err
  }
  expect(error).to.be.instanceOf(Error)
}

describe('mongodb', () => {
  it('does not depend on the unmaintained marsdb package', () => {
    const { dependencies, devDependencies } = JSON.parse(fs.readFileSync('package.json', 'utf8'))
    expect(dependencies).to.not.have.property('marsdb')
    expect(devDependencies).to.not.have.property('marsdb')
  })

  it('rejects $where selectors instead of evaluating them as code', async () => {
    await db.ordersCollection.insert({ orderId: 'mongodb-spec-where', totalPrice: 1 })
    await expectRejection(db.ordersCollection.find({ $where: 'global.mongodbSpecInjected = true' }))
    // @ts-expect-error probing for an injected global
    expect(global.mongodbSpecInjected).to.equal(undefined)
  })

  it('rejects unknown query operators', async () => {
    await expectRejection(db.ordersCollection.find({ orderId: { $regex: '.*' } }))
  })

  it('rejects unsupported selectors even when no document is compared', async () => {
    const empty = new db.Collection('empty')
    await expectRejection(empty.find({ $where: 'true' }))
    await expectRejection(empty.findOne({ orderId: { $regex: '.*' } }))
    await expectRejection(empty.count({ $where: 'true' }))
    await expectRejection(empty.update({ $where: 'true' }, { $set: { a: 1 } }))
    await db.ordersCollection.insert({ orderId: 'mongodb-spec-short-circuit' })
    await expectRejection(db.ordersCollection.find({ orderId: 'no-such-order', $where: 'true' }))
  })

  it('finds documents by field equality and $ne/$in operators', async () => {
    const _id = await db.reviewsCollection.insert({ product: 4242, message: 'spec', author: 'a@b.c', likesCount: 0, likedBy: ['x@y.z'] })
    expect(await db.reviewsCollection.findOne({ _id })).to.include({ product: 4242, message: 'spec' })
    expect(await db.reviewsCollection.find({ product: 4242, likedBy: 'x@y.z' })).to.have.length(1)
    expect(await db.reviewsCollection.find({ product: 4242, likedBy: { $ne: 'x@y.z' } })).to.have.length(0)
    expect(await db.reviewsCollection.find({ product: { $in: [4242, 4243] } })).to.have.length(1)
    expect(await db.reviewsCollection.count({ product: 4242 })).to.equal(1)
  })

  it('returns copies so callers cannot change stored documents', async () => {
    const _id = await db.reviewsCollection.insert({ product: 4244, message: 'original', likedBy: [] })
    const review = await db.reviewsCollection.findOne({ _id })
    review.message = 'changed'
    review.likedBy.push('x@y.z')
    expect(await db.reviewsCollection.findOne({ _id })).to.deep.include({ message: 'original', likedBy: [] })
  })

  it('updates only the first match unless multi is set and applies $set, $inc and $push', async () => {
    await db.reviewsCollection.insert({ product: 4245, message: 'one', likesCount: 0, likedBy: [] })
    await db.reviewsCollection.insert({ product: 4245, message: 'two', likesCount: 0, likedBy: [] })

    const single = await db.reviewsCollection.update({ product: 4245 }, { $inc: { likesCount: 1 }, $push: { likedBy: 'x@y.z' } })
    expect(single.modified).to.equal(1)
    expect(single.original[0].likesCount).to.equal(0)
    expect(single.updated[0]).to.deep.include({ likesCount: 1, likedBy: ['x@y.z'] })

    const multi = await db.reviewsCollection.update({ product: 4245 }, { $set: { message: 'both' } }, { multi: true })
    expect(multi.modified).to.equal(2)
    expect(await db.reviewsCollection.find({ product: 4245, message: 'both' })).to.have.length(2)
  })

  it('rejects unknown update operators', async () => {
    await expectRejection(db.reviewsCollection.update({ product: 4245 }, { $rename: { message: 'text' } }))
  })
})
