/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import { makeRandomString } from '../../data/datacreator'
const expect = chai.expect

describe('datacreator', () => {
  afterEach(() => {
    sinon.restore()
  })

  it('generates random strings without relying on Math.random', () => {
    sinon.stub(Math, 'random').returns(0)

    const first = makeRandomString(24)
    const second = makeRandomString(24)

    expect(first).to.have.lengthOf(24)
    expect(first).to.not.equal(second)
  })
})
