/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import * as accuracy from '../../lib/accuracy'

const expect = chai.expect

describe('accuracy', () => {
  it('should report 0 total accuracy instead of NaN when no coding challenge was solved yet', () => {
    expect(accuracy.totalFindItAccuracy()).to.equal(0)
    expect(accuracy.totalFixItAccuracy()).to.equal(0)
  })
})
