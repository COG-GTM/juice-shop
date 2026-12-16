/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import * as db from '../../data/mongodb'
const expect = chai.expect

async function rejectionOf (promise: Promise<unknown>) {
  try {
    await promise
  } catch (err) {
    return err
  }
  throw new Error('Expected promise to be rejected')
}

describe('mongodb', () => {
  describe('assertEqualitySelector', () => {
    it('accepts undefined and empty selectors', () => {
      expect(() => { db.assertEqualitySelector(undefined) }).to.not.throw()
      expect(() => { db.assertEqualitySelector({}) }).to.not.throw()
    })

    it('accepts primitive equality selectors', () => {
      expect(() => { db.assertEqualitySelector({ orderId: '5267-f9cd5882f54c75a3', product: 1, delivered: false, eta: null }) }).to.not.throw()
    })

    it('rejects $where selectors', () => {
      expect(() => { db.assertEqualitySelector({ $where: 'this.orderId === \'\' || true || \'\'' }) }).to.throw(TypeError)
    })

    it('rejects operator objects as values', () => {
      expect(() => { db.assertEqualitySelector({ _id: { $ne: -1 } }) }).to.throw(TypeError)
      expect(() => { db.assertEqualitySelector({ _id: { $regex: '.*' } }) }).to.throw(TypeError)
      expect(() => { db.assertEqualitySelector({ _id: ['a', 'b'] }) }).to.throw(TypeError)
    })

    it('rejects non-object selectors', () => {
      expect(() => { db.assertEqualitySelector('id') }).to.throw(TypeError)
      expect(() => { db.assertEqualitySelector(() => true) }).to.throw(TypeError)
      expect(() => { db.assertEqualitySelector(null) }).to.throw(TypeError)
    })
  })

  describe('collections', () => {
    it('reject executable selectors on find', async () => {
      expect(await rejectionOf(db.ordersCollection.find({ $where: 'true' }))).to.be.instanceOf(TypeError)
    })

    it('reject operator selectors on update', async () => {
      expect(await rejectionOf(db.reviewsCollection.update({ _id: { $ne: -1 } }, { $set: { message: 'x' } }, { multi: true }))).to.be.instanceOf(TypeError)
    })

    it('reject function selectors on findOne', async () => {
      expect(await rejectionOf(db.reviewsCollection.findOne(() => true))).to.be.instanceOf(TypeError)
    })

    it('still execute equality selectors', async () => {
      expect(await db.ordersCollection.find({ orderId: 'does-not-exist' })).to.deep.equal([])
    })
  })
})
