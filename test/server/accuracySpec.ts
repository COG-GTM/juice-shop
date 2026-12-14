/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import { storeFindItVerdict, calculateFindItAccuracy } from '../../lib/accuracy'
import { type ChallengeKey } from 'models/challenge'

const expect = chai.expect

describe('accuracy', () => {
  afterEach(() => {
    delete (Object.prototype as any)['find it']
    delete (Object.prototype as any).attempts
  })

  it('does not write verdicts onto Object.prototype for a "__proto__" challenge key', () => {
    try {
      storeFindItVerdict('__proto__' as ChallengeKey, true)
    } catch {}

    expect(({} as any)['find it']).to.equal(undefined)
    expect(({} as any).attempts).to.equal(undefined)
  })

  it('tracks accuracy of regular challenge keys', () => {
    storeFindItVerdict('accuracySpecChallenge' as ChallengeKey, false)
    storeFindItVerdict('accuracySpecChallenge' as ChallengeKey, true)

    expect(calculateFindItAccuracy('accuracySpecChallenge' as ChallengeKey)).to.equal(0.5)
  })
})
