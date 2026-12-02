/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { challenges } from '../../data/datacache'
import { type Challenge } from 'data/types'
import { continueCode } from '../../routes/continueCode'
import * as continueCodes from '../../lib/continueCode'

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

  it('should be a signed code that decodes to the IDs of solved challenges', () => {
    challenges.scoreBoardChallenge = { id: 1, solved: true } as unknown as Challenge
    challenges.adminSectionChallenge = { id: 2, solved: true } as unknown as Challenge
    challenges.continueCodeChallenge = { id: 3, solved: false } as unknown as Challenge

    continueCode()(req, res)
    const code = res.json.firstCall.args[0].continueCode
    expect(code).to.match(/^[a-zA-Z0-9]+$/)
    expect(continueCodes.decode('challenges', code)).to.deep.equal([1, 2])
  })

  it('should not use the formerly hard-coded public salt', () => {
    challenges.scoreBoardChallenge = { id: 1, solved: true } as unknown as Challenge
    challenges.adminSectionChallenge = { id: 2, solved: true } as unknown as Challenge
    challenges.continueCodeChallenge = { id: 3, solved: false } as unknown as Challenge

    continueCode()(req, res)
    expect(res.json.firstCall.args[0].continueCode).to.not.equal('yXjv6Z5jWJnzD6a3YvmwPRXK7roAyzHDde2Og19yEN84plqxkMBbLVQrDeoY')
  })
})

describe('continue code signature', () => {
  it('should reject codes forged with the formerly hard-coded public salts', () => {
    expect(continueCodes.decode('challenges', 'yXjv6Z5jWJnzD6a3YvmwPRXK7roAyzHDde2Og19yEN84plqxkMBbLVQrDeoY')).to.deep.equal([])
    expect(continueCodes.decode('challenges', '69OxrZ8aJEgxONZyWoz1Dw4BvXmRGkM6Ae9M7k2rK63YpqQLPjnlb5V5LvDj')).to.deep.equal([])
    expect(continueCodes.decode('findIt', 'Xg9oK0VdbW5g1KX9G7JYnqLpz3rAPBh6p4eRlkDM6EaBON2QoPmxjyvwMrP6')).to.deep.equal([])
    expect(continueCodes.decode('fixIt', 'y28BEPE2k3yRrdz5p6DGqJONnj41n5UEWawYWgBMoVmL79bKZ8Qve0Xl5QLW')).to.deep.equal([])
  })

  it('should reject a code whose signature was tampered with', () => {
    const code = continueCodes.encode('challenges', [1, 2]) as string
    const tampered = code.slice(0, -1) + (code.endsWith('a') ? 'b' : 'a')
    expect(continueCodes.decode('challenges', tampered)).to.deep.equal([])
  })

  it('should reject a code issued for a different continue code type', () => {
    const code = continueCodes.encode('challenges', [1, 2]) as string
    expect(continueCodes.decode('findIt', code)).to.deep.equal([])
    expect(continueCodes.decode('fixIt', code)).to.deep.equal([])
  })
})
