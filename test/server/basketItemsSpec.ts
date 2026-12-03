/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { BasketItemModel } from '../../models/basketitem'
import { QuantityModel } from '../../models/quantity'
import { quantityCheckBeforeBasketItemUpdate } from '../../routes/basketItems'

const expect = chai.expect
chai.use(sinonChai)

describe('basketItems', () => {
  afterEach(() => {
    sinon.restore()
  })

  it('should pass an error to next() when updating the quantity of an item whose product has no stock entry', async () => {
    sinon.stub(BasketItemModel, 'findOne').resolves({ ProductId: 4711 } as any)
    sinon.stub(QuantityModel, 'findOne').resolves(null)
    const req: any = { params: { id: 1 }, body: { quantity: 2 }, headers: {} }
    const res: any = { status: sinon.stub().returnsThis(), json: sinon.spy() }
    const next = sinon.spy()

    await quantityCheckBeforeBasketItemUpdate()(req, res, next)

    expect(next).to.have.callCount(1)
    expect(next.firstCall.args[0]).to.be.an('error')
    expect(next.firstCall.args[0].message).to.equal('No such product found!')
  })
})
