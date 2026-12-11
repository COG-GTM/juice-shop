/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { challenges } from '../../data/datacache'
import { type Challenge } from 'data/types'
import Hashids from 'hashids/cjs'
import { continueCode } from '../../routes/continueCode'
import { restoreProgress } from '../../routes/restoreProgress'

const expect = chai.expect
chai.use(sinonChai)

describe('continueCode', () => {
  let req: any
  let res: any

  beforeEach(() => {
    req = {}
    res = { json: sinon.spy() }
  })

  it('should be empty when no challenges are solved', () => {
    challenges.scoreBoardChallenge = { solved: false } as unknown as Challenge
    challenges.adminSectionChallenge = { solved: false } as unknown as Challenge

    continueCode()(req, res)
    expect(res.json).to.have.been.calledWith({ continueCode: undefined })
  })

  it('should be hashid value of IDs of solved challenges', () => {
    challenges.scoreBoardChallenge = { id: 1, solved: true } as unknown as Challenge
    challenges.adminSectionChallenge = { id: 2, solved: true } as unknown as Challenge
    challenges.continueCodeChallenge = { id: 3, solved: false } as unknown as Challenge

    continueCode()(req, res)
    const code: string = res.json.firstCall.args[0].continueCode
    expect(code.startsWith('yXjv6Z5jWJnzD6a3YvmwPRXK7roAyzHDde2Og19yEN84plqxkMBbLVQrDeoY')).to.equal(true)
    expect(code).to.match(/^[a-zA-Z0-9]{60}[0-9a-f]{64}$/)
  })

  describe('restoreProgress', () => {
    beforeEach(() => {
      res = { json: sinon.spy(), end: sinon.spy(), send: sinon.spy(), status: sinon.stub() }
      res.status.returns(res)
    })

    it('rejects a continue code forged with the source-visible salt', () => {
      challenges.continueCodeChallenge = { id: 3, solved: false, save: sinon.stub().resolves() } as unknown as Challenge
      const forged = new Hashids('this is my salt', 60, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890').encode(999)

      restoreProgress()({ params: { continueCode: forged } } as any, res)

      expect(res.status).to.have.been.calledWith(404)
      expect(challenges.continueCodeChallenge.solved).to.equal(false)
    })

    it('restores progress from a continue code issued by the server', () => {
      challenges.scoreBoardChallenge = { id: 1, solved: true, save: sinon.stub().resolves() } as unknown as Challenge
      challenges.adminSectionChallenge = { id: 2, solved: false, save: sinon.stub().resolves() } as unknown as Challenge
      challenges.continueCodeChallenge = { id: 3, solved: true, save: sinon.stub().resolves() } as unknown as Challenge
      continueCode()(req, { json: (body: { continueCode: string }) => { req.code = body.continueCode } } as any)

      restoreProgress()({ params: { continueCode: req.code } } as any, res)

      expect(res.json).to.have.been.calledWith({ data: '2 solved challenges have been restored.' })
    })
  })
})
