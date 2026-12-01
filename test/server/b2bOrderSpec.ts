/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'path'
import fs from 'fs'
import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { challenges } from '../../data/datacache'
import { type Challenge } from 'data/types'
import { b2bOrder } from '../../routes/b2bOrder'
const expect = chai.expect
chai.use(sinonChai)

describe('b2bOrder', () => {
  let req: any
  let res: any
  let next: any
  let save: any

  beforeEach(() => {
    req = { body: { } }
    res = { json: sinon.spy(), status: sinon.stub() }
    res.status.returns(res)
    next = sinon.spy()
    save = () => ({
      then () { }
    })
    challenges.rceChallenge = { solved: false, save } as unknown as Challenge
  })

  it('does not import notevil or node:vm', () => {
    const source = fs.readFileSync(path.resolve(__dirname, '../../routes/b2bOrder.ts'), 'utf8')

    expect(source).to.not.match(/from\s+['"]notevil['"]|require\(['"]notevil['"]\)/)
    expect(source).to.not.match(/from\s+['"](node:)?vm['"]|require\(['"](node:)?vm['"]\)/)
  })

  it('infinite loop payload is rejected without being evaluated', () => {
    req.body.orderLinesData = '(function dos() { while(true); })()'

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(next).to.have.callCount(0)
    expect(res.json).to.have.been.calledOnceWith({ error: 'Invalid orderLinesData: expected a JSON order line or array of order lines' })
    expect(challenges.rceChallenge.solved).to.equal(false)
  })

  it('catastrophic backtracking regex payload is rejected immediately instead of blocking the event loop', () => {
    req.body.orderLinesData = '/((a+)+)b/.test("aaaaaaaaaaaaaaaaaaaaaaaaaaaaa")'

    const start = Date.now()
    b2bOrder()(req, res, next)

    expect(Date.now() - start).to.be.below(500)
    expect(res.status).to.have.been.calledWith(400)
    expect(res.json).to.have.been.calledOnceWith({ error: 'Invalid orderLinesData: expected a JSON order line or array of order lines' })
  })

  it('sandbox breakout payload is rejected without being evaluated', () => {
    req.body.orderLinesData = 'this.constructor.constructor("return process")().exit()'

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(res.json).to.have.been.calledOnceWith({ error: 'Invalid orderLinesData: expected a JSON order line or array of order lines' })
  })

  it('non-string orderLinesData is rejected', () => {
    req.body.orderLinesData = { productId: 12, quantity: 1 }

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(res.json).to.have.been.calledOnceWith({ error: 'Invalid orderLinesData: expected a JSON order line or array of order lines' })
  })

  it('explicit null orderLinesData is rejected', () => {
    req.body.orderLinesData = null

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(res.json).to.have.been.calledOnceWith({ error: 'Invalid orderLinesData: expected a JSON order line or array of order lines' })
  })

  it('empty orderLinesData is rejected', () => {
    req.body.orderLinesData = ''

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(res.json).to.have.been.calledOnceWith({ error: 'Invalid orderLinesData: expected a JSON order line or array of order lines' })
  })

  it('missing orderLinesData still returns an order confirmation', () => {
    b2bOrder()(req, res, next)

    expect(res.json).to.have.been.calledWith(sinon.match.has('orderNo'))
  })

  it('accepts an array of order lines as documented in Swagger', () => {
    req.body.orderLinesData = '[{"productId": 12,"quantity": 10000,"customerReference": ["PO0000001.2", "SM20180105|042"],"couponCode": "pes[Bh.u*t"},{"productId": 13,"quantity": 2000,"customerReference": "PO0000003.4"}]'

    b2bOrder()(req, res, next)

    expect(res.json).to.have.been.calledWith(sinon.match.has('orderNo'))
  })

  it('rejects order lines violating the schema', () => {
    req.body.orderLinesData = '[{"productId": 12,"quantity": 0}]'

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(res.json).to.have.been.calledOnceWith({ error: 'Invalid orderLinesData: expected a JSON order line or array of order lines' })
  })

  it('rejects order lines with a zero productId', () => {
    req.body.orderLinesData = '[{"productId": 0,"quantity": 1}]'

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(res.json).to.have.been.calledOnceWith({ error: 'Invalid orderLinesData: expected a JSON order line or array of order lines' })
  })

  it('rejects order lines with a negative productId', () => {
    req.body.orderLinesData = '[{"productId": 1,"quantity": 1},{"productId": -5,"quantity": 1}]'

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(res.json).to.have.been.calledOnceWith({ error: 'Invalid orderLinesData: expected a JSON order line or array of order lines' })
  })

  it('accepts exactly 1000 order lines', () => {
    req.body.orderLinesData = JSON.stringify(Array(1000).fill({ productId: 1, quantity: 1 }))

    b2bOrder()(req, res, next)

    expect(res.json).to.have.been.calledWith(sinon.match.has('orderNo'))
  })

  it('rejects more than 1000 order lines', () => {
    req.body.orderLinesData = JSON.stringify(Array(1001).fill({ productId: 1, quantity: 1 }))

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(res.json).to.have.been.calledOnceWith({ error: 'Invalid orderLinesData: expected a JSON order line or array of order lines' })
  })

  it('accepts orderLinesData of exactly 100000 characters', () => {
    const prefix = '{"productId":1,"quantity":1,"customerReference":"'
    req.body.orderLinesData = prefix + 'x'.repeat(100000 - prefix.length - 2) + '"}'
    expect(req.body.orderLinesData).to.have.lengthOf(100000)

    b2bOrder()(req, res, next)

    expect(res.json).to.have.been.calledWith(sinon.match.has('orderNo'))
  })

  it('rejects orderLinesData longer than 100000 characters', () => {
    const prefix = '{"productId":1,"quantity":1,"customerReference":"'
    req.body.orderLinesData = prefix + 'x'.repeat(100001 - prefix.length - 2) + '"}'
    expect(req.body.orderLinesData).to.have.lengthOf(100001)

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(res.json).to.have.been.calledOnceWith({ error: 'Invalid orderLinesData: expected a JSON order line or array of order lines' })
  })

  it('deserializing JSON as documented in Swagger should not solve "rceChallenge"', () => {
    req.body.orderLinesData = '{"productId": 12,"quantity": 10000,"customerReference": ["PO0000001.2", "SM20180105|042"],"couponCode": "pes[Bh.u*t"}'

    b2bOrder()(req, res, next)

    expect(res.json).to.have.been.calledWith(sinon.match.has('orderNo'))
    expect(challenges.rceChallenge.solved).to.equal(false)
  })

  it('deserializing arbitrary JSON should not solve "rceChallenge"', () => {
    req.body.orderLinesData = '{"hello": "world", "foo": 42, "bar": [false, true]}'

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(challenges.rceChallenge.solved).to.equal(false)
  })

  it('deserializing broken JSON should not solve "rceChallenge"', () => {
    req.body.orderLinesData = '{ "productId: 28'

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(challenges.rceChallenge.solved).to.equal(false)
  })
})
