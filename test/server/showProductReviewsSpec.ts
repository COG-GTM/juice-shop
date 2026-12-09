/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import * as db from '../../data/mongodb'
import { showProductReviews } from '../../routes/showProductReviews'
const expect = chai.expect
chai.use(sinonChai)

describe('showProductReviews', () => {
  let req: any
  let res: any
  let next: any
  let find: sinon.SinonStub

  beforeEach(() => {
    req = { params: {}, headers: {} }
    res = { json: sinon.spy(), status: sinon.stub() }
    res.status.returns(res)
    next = sinon.spy()
    find = sinon.stub(db.reviewsCollection, 'find').resolves([])
  })

  afterEach(() => {
    find.restore()
  })

  it('queries reviews with a plain numeric product selector', () => {
    req.params.id = '1'

    showProductReviews()(req, res, next)

    expect(find).to.have.been.calledOnceWithExactly({ product: 1 })
  })

  for (const id of ['sleep(1000)', 'abc', '1 || true', '1; process.exit()', '-1', '1.5', '']) {
    it(`rejects non-numeric product id "${id}" without querying`, () => {
      req.params.id = id

      showProductReviews()(req, res, next)

      expect(res.status).to.have.been.calledWith(400)
      expect(find.called).to.equal(false)
    })
  }

  it('never passes a $where clause to the reviews collection', () => {
    for (const id of ['1', '2', 'sleep(1000)', '1 || this.author']) {
      req.params.id = id
      showProductReviews()(req, res, next)
    }

    for (const call of find.getCalls()) {
      expect(call.args[0]).to.not.have.property('$where')
    }
  })
})
