/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { b2bOrder, parseOrderLines } from '../../routes/b2bOrder'
const expect = chai.expect
chai.use(sinonChai)

describe('b2bOrder', () => {
  let req: any
  let res: any
  let next: any

  beforeEach(() => {
    req = { body: { } }
    res = { json: sinon.spy(), status: sinon.stub() }
    res.status.returns(res)
    next = sinon.spy()
  })

  it('infinite loop payload is rejected without being evaluated', () => {
    req.body.orderLinesData = '(function dos() { while(true); })()'

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
    expect(next.callCount).to.equal(0)
  })

  it('busy spinning regex payload is rejected without being evaluated', () => {
    req.body.orderLinesData = '/((a+)+)b/.test("aaaaaaaaaaaaaaaaaaaaaaaaaaaaa")'

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
  })

  it('JSON as documented in Swagger is accepted', () => {
    req.body.orderLinesData = '{"productId": 12,"quantity": 10000,"customerReference": ["PO0000001.2", "SM20180105|042"],"couponCode": "pes[Bh.u*t"}'

    b2bOrder()(req, res, next)

    expect(res.status.callCount).to.equal(0)
    expect(res.json).to.have.been.calledWithMatch({ orderNo: sinon.match.string })
  })

  it('arbitrary JSON that is not an order line is rejected', () => {
    req.body.orderLinesData = '{"hello": "world", "foo": 42, "bar": [false, true]}'

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
  })

  it('broken JSON is rejected', () => {
    req.body.orderLinesData = '{ "productId: 28'

    b2bOrder()(req, res, next)

    expect(res.status).to.have.been.calledWith(400)
  })

  it('missing orderLinesData is accepted', () => {
    b2bOrder()(req, res, next)

    expect(res.json).to.have.been.calledWithMatch({ orderNo: sinon.match.string })
  })

  it('parses arrays of order lines', () => {
    expect(parseOrderLines('[{"productId": 1, "quantity": 2}, {"productId": 3, "quantity": 4, "customerReference": "PO1"}]')).to.have.length(2)
  })

  it('rejects order lines with non-integer quantity', () => {
    expect(() => parseOrderLines([{ productId: 1, quantity: 1.5 }])).to.throw()
  })
})
