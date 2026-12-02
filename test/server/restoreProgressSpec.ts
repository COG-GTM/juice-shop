/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { challenges } from '../../data/datacache'
import { type Challenge } from 'data/types'
import { restoreProgress } from '../../routes/restoreProgress'

const expect = chai.expect
chai.use(sinonChai)

describe('restoreProgress', () => {
  let res: any
  let originalChallenges: typeof challenges

  before(() => {
    originalChallenges = { ...challenges }
  })

  afterEach(() => {
    for (const key of Object.keys(challenges) as Array<keyof typeof challenges>) {
      delete challenges[key]
    }
    Object.assign(challenges, originalChallenges)
  })

  beforeEach(() => {
    res = { json: sinon.spy(), end: sinon.spy(), status: sinon.stub().returnsThis(), send: sinon.spy() }
  })

  it('does not re-solve challenges that are already solved', () => {
    const save = sinon.stub().resolves({})
    challenges.scoreBoardChallenge = { id: 1, solved: true, save } as unknown as Challenge
    challenges.adminSectionChallenge = { id: 2, solved: true, save } as unknown as Challenge
    challenges.continueCodeChallenge = { id: 3, solved: true } as unknown as Challenge

    restoreProgress()({ params: { continueCode: 'yXjv6Z5jWJnzD6a3YvmwPRXK7roAyzHDde2Og19yEN84plqxkMBbLVQrDeoY' } } as any, res)

    expect(save.called).to.equal(false)
    expect(res.json).to.have.been.calledWith({ data: '2 solved challenges have been restored.' })
  })

  it('restores challenges that are not yet solved', () => {
    const save = sinon.stub().returns(new Promise(() => {}))
    challenges.scoreBoardChallenge = { id: 1, solved: false, save } as unknown as Challenge
    challenges.adminSectionChallenge = { id: 2, solved: true, save } as unknown as Challenge
    challenges.continueCodeChallenge = { id: 3, solved: true } as unknown as Challenge

    restoreProgress()({ params: { continueCode: 'yXjv6Z5jWJnzD6a3YvmwPRXK7roAyzHDde2Og19yEN84plqxkMBbLVQrDeoY' } } as any, res)

    expect(save.callCount).to.equal(1)
    expect(challenges.scoreBoardChallenge.solved).to.equal(true)
  })
})
