/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { b2bOrder } from '../../routes/b2bOrder'
const expect = chai.expect
chai.use(sinonChai)

describe('b2bOrder', () => {
  let req: any
  let res: any

  beforeEach(() => {
    req = { body: { } }
    res = { json: sinon.spy(), status: sinon.stub() }
    res.status.returns(res)
  })

  it('accepts a single order line as documented in Swagger', () => {
    req.body.orderLinesData = '{"productId": 12,"quantity": 10000,"customerReference": ["PO0000001.2", "SM20180105|042"],"couponCode": "pes[Bh.u*t"}'

    b2bOrder()(req, res)

    expect(res.status).to.have.callCount(0)
    expect(res.json).to.have.been.calledWithMatch({ orderNo: sinon.match.string, paymentDue: sinon.match.string })
  })

  it('accepts an array of order lines as documented in Swagger', () => {
    req.body.orderLinesData = '[{"productId": 12,"quantity": 10000,"customerReference": ["PO0000001.2", "SM20180105|042"],"couponCode": "pes[Bh.u*t"},{"productId": 13,"quantity": 2000,"customerReference": "PO0000003.4"}]'

    b2bOrder()(req, res)

    expect(res.status).to.have.callCount(0)
  })

  it('accepts orders without order lines data', () => {
    b2bOrder()(req, res)

    expect(res.status).to.have.callCount(0)
    expect(res.json).to.have.been.calledWithMatch({ orderNo: sinon.match.string })
  })

  it('rejects arbitrary JSON not matching the order line schema', () => {
    req.body.orderLinesData = '{"hello": "world", "foo": 42, "bar": [false, true]}'

    b2bOrder()(req, res)

    expect(res.status).to.have.been.calledWith(400)
  })

  it('accepts order lines with additional customer specific fields', () => {
    req.body.orderLinesData = '{"productId": 1, "quantity": 1, "deliveryNote": "Gate 4"}'

    b2bOrder()(req, res)

    expect(res.status).to.have.callCount(0)
    expect(res.json).to.have.callCount(1)
  })

  it('rejects more than 100 order lines', () => {
    req.body.orderLinesData = JSON.stringify(Array(101).fill({ productId: 1, quantity: 1 }))

    b2bOrder()(req, res)

    expect(res.status).to.have.been.calledWith(400)
  })

  it('rejects more than 10 customer references', () => {
    req.body.orderLinesData = JSON.stringify({ productId: 1, quantity: 1, customerReference: Array(11).fill('PO1') })

    b2bOrder()(req, res)

    expect(res.status).to.have.been.calledWith(400)
  })

  it('accepts strings of up to 100 characters', () => {
    req.body.orderLinesData = JSON.stringify({ productId: 1, quantity: 1, customerReference: 'x'.repeat(100), couponCode: 'x'.repeat(100) })

    b2bOrder()(req, res)

    expect(res.status).to.have.callCount(0)
  })

  it('rejects customer references longer than 100 characters', () => {
    req.body.orderLinesData = JSON.stringify({ productId: 1, quantity: 1, customerReference: ['x'.repeat(101)] })

    b2bOrder()(req, res)

    expect(res.status).to.have.been.calledWith(400)
  })

  it('rejects coupon codes longer than 100 characters', () => {
    req.body.orderLinesData = JSON.stringify({ productId: 1, quantity: 1, couponCode: 'x'.repeat(101) })

    b2bOrder()(req, res)

    expect(res.status).to.have.been.calledWith(400)
  })

  it('rejects broken JSON', () => {
    req.body.orderLinesData = '{ "productId: 28'

    b2bOrder()(req, res)

    expect(res.status).to.have.been.calledWith(400)
  })

  it('rejects non-string order lines data', () => {
    req.body.orderLinesData = { productId: 1, quantity: 1 }

    b2bOrder()(req, res)

    expect(res.status).to.have.been.calledWith(400)
  })

  it('rejects JavaScript code immediately instead of executing it', () => {
    const payloads = [
      'while(true){}',
      '(function dos() { while(true); })()',
      '/((a+)+)b/.test("aaaaaaaaaaaaaaaaaaaaaaaaaaaaa")',
      'this.constructor.constructor("return process")().exit()'
    ]
    for (const payload of payloads) {
      res.status.resetHistory()
      req.body.orderLinesData = payload
      const start = Date.now()

      b2bOrder()(req, res)

      expect(res.status).to.have.been.calledWith(400)
      expect(Date.now() - start).to.be.below(100)
    }
  })
})
