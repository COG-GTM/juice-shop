/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { addWalletBalance } from '../../routes/wallet'
import { CardModel } from '../../models/card'
import { WalletModel } from '../../models/wallet'
const expect = chai.expect
chai.use(sinonChai)

describe('wallet', () => {
  let req: any
  let res: any
  let increment: sinon.SinonStub

  beforeEach(() => {
    req = { body: { UserId: 1, paymentId: 1, balance: 50 } }
    res = { status: sinon.stub().returnsThis(), json: sinon.spy() }
    increment = sinon.stub(WalletModel, 'increment').resolves()
    sinon.useFakeTimers({ now: new Date(2026, 5, 15), toFake: ['Date'] })
  })

  afterEach(() => {
    sinon.restore()
  })

  it('should not credit the wallet when the card is expired', async () => {
    const now = new Date()
    sinon.stub(CardModel, 'findOne').resolves({ id: 1, UserId: 1, expYear: now.getFullYear() - 1, expMonth: 12 } as unknown as CardModel)

    await addWalletBalance()(req, res, () => {})

    expect(res.status).to.have.been.calledWith(402)
    expect(increment).to.have.callCount(0)
  })

  it('should credit the wallet when the card expires this month', async () => {
    const now = new Date()
    sinon.stub(CardModel, 'findOne').resolves({ id: 1, UserId: 1, expYear: now.getFullYear(), expMonth: now.getMonth() + 1 } as unknown as CardModel)

    await addWalletBalance()(req, res, () => {})

    expect(res.status).to.have.been.calledWith(200)
    expect(increment).to.have.been.calledWith({ balance: 50 })
  })

  it('should not credit the wallet when the card expired last month', async () => {
    const lastMonth = new Date()
    lastMonth.setDate(1)
    lastMonth.setMonth(lastMonth.getMonth() - 1)
    sinon.stub(CardModel, 'findOne').resolves({ id: 1, UserId: 1, expYear: lastMonth.getFullYear(), expMonth: lastMonth.getMonth() + 1 } as unknown as CardModel)

    await addWalletBalance()(req, res, () => {})

    expect(res.status).to.have.been.calledWith(402)
    expect(increment).to.have.callCount(0)
  })

  it('should credit the validated amount when the card is valid', async () => {
    sinon.stub(CardModel, 'findOne').resolves({ id: 1, UserId: 1, expYear: 2099, expMonth: 12 } as unknown as CardModel)

    await addWalletBalance()(req, res, () => {})

    expect(res.status).to.have.been.calledWith(200)
    expect(increment).to.have.been.calledWith({ balance: 50 })
  })
})
