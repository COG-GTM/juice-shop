/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import { assertSafeSelector, reviewsCollection } from '../../data/mongodb'
const expect = chai.expect

describe('mongodb', () => {
  describe('assertSafeSelector', () => {
    it('allows plain equality and operator selectors', () => {
      expect(() => { assertSafeSelector({ _id: 'abc' }) }).to.not.throw()
      expect(() => { assertSafeSelector({ product: 1, likesCount: { $gt: 0 } }) }).to.not.throw()
      expect(() => { assertSafeSelector(undefined) }).to.not.throw()
    })

    it('rejects top-level $where selectors', () => {
      expect(() => { assertSafeSelector({ $where: 'true' }) }).to.throw('$where selectors are not allowed')
    })

    it('rejects $where nested in field, logical and $elemMatch operators', () => {
      expect(() => { assertSafeSelector({ _id: { $where: 'true' } }) }).to.throw()
      expect(() => { assertSafeSelector({ $or: [{ _id: 'x' }, { $where: 'true' }] }) }).to.throw()
      expect(() => { assertSafeSelector({ likedBy: { $elemMatch: { $where: 'true' } } }) }).to.throw()
    })

    it('rejects function selectors', () => {
      expect(() => { assertSafeSelector(() => true) }).to.throw()
    })
  })

  describe('collections', () => {
    it('never evaluate $where code passed in a selector', async () => {
      const g = global as any
      delete g.__marsdbWherePwned
      expect(() => reviewsCollection.update({ _id: { $elemMatch: { $where: 'global.__marsdbWherePwned = true' } } }, { $set: { message: 'x' } })).to.throw()
      expect(() => reviewsCollection.find({ $where: 'global.__marsdbWherePwned = true' })).to.throw()
      expect(g.__marsdbWherePwned).to.equal(undefined)
    })
  })
})
