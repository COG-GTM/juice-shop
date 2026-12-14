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
import crypto from 'node:crypto'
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

    it('restores progress from a continue code issued by the server', async () => {
      const savable = (fields: object) => {
        const challenge: any = { ...fields }
        challenge.save = sinon.stub().callsFake(async () => challenge)
        return challenge as Challenge
      }
      challenges.scoreBoardChallenge = savable({ id: 1, solved: true, name: 'Score Board', key: 'scoreBoardChallenge' })
      challenges.adminSectionChallenge = savable({ id: 2, solved: false, name: 'Admin Section', key: 'adminSectionChallenge' })
      challenges.continueCodeChallenge = savable({ id: 3, solved: true, name: 'Imaginary Challenge', key: 'continueCodeChallenge' })
      continueCode()(req, { json: (body: { continueCode: string }) => { req.code = body.continueCode } } as any)
      challenges.scoreBoardChallenge.solved = false

      restoreProgress()({ params: { continueCode: req.code } } as any, res)
      await new Promise((resolve) => setImmediate(resolve))

      expect(res.json).to.have.been.calledWith({ data: '2 solved challenges have been restored.' })
      expect(challenges.scoreBoardChallenge.solved).to.equal(true)
      expect(challenges.adminSectionChallenge.solved).to.equal(false)
    })
  })

  describe('signing key', () => {
    const modulePath = require.resolve('../../routes/continueCode')
    const originalSecret = process.env.CONTINUE_CODE_SECRET

    afterEach(() => {
      if (originalSecret === undefined) delete process.env.CONTINUE_CODE_SECRET
      else process.env.CONTINUE_CODE_SECRET = originalSecret
      delete require.cache[modulePath]
    })

    it('is random when CONTINUE_CODE_SECRET is set to an empty string', () => {
      process.env.CONTINUE_CODE_SECRET = ''
      delete require.cache[modulePath]
      const { signContinueCode } = require('../../routes/continueCode')

      const signedWithBlankKey = 'abc' + crypto.createHmac('sha256', '').update('challenges:abc').digest('hex')

      expect(signContinueCode('challenges', 'abc')).to.not.equal(signedWithBlankKey)
    })
  })
})
