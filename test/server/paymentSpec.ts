/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import { chargeCard, isValidTopUpAmount } from '../../lib/payment'
const expect = chai.expect

describe('payment', () => {
  const card: any = { id: 42, expMonth: 6, expYear: 2090 }
  const now = new Date('2090-06-15')

  it('should accept integer top-up amounts within limits', () => {
    expect(isValidTopUpAmount(10)).to.equal(true)
    expect(isValidTopUpAmount(1000)).to.equal(true)
  })

  it('should reject out-of-range, fractional and non-numeric top-up amounts', () => {
    for (const amount of [9, 1001, 0, -10, 10.5, '100', null, undefined, NaN, Infinity]) {
      expect(isValidTopUpAmount(amount)).to.equal(false)
    }
  })

  it('should confirm the charged amount for a valid card', async () => {
    expect(await chargeCard(card, 100, now)).to.deep.equal({ cardId: 42, amount: 100 })
  })

  it('should not charge an expired card', async () => {
    expect(await chargeCard({ ...card, expMonth: 5 }, 100, now)).to.equal(null)
    expect(await chargeCard({ ...card, expYear: 2089 }, 100, now)).to.equal(null)
  })

  it('should not charge an invalid amount', async () => {
    expect(await chargeCard(card, 1000000, now)).to.equal(null)
  })
})
