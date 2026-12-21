/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import sinon from 'sinon'
import sinonChai from 'sinon-chai'
import fs from 'node:fs'
import * as accuracy from '../../lib/accuracy'
import { checkCorrectFix } from '../../routes/vulnCodeFixes'
import { checkVulnLines } from '../../routes/vulnCodeSnippet'

const expect = chai.expect
chai.use(sinonChai)

const pwnedHint = '  - toString: !!js/function "function () { global.__infoYamlPwned = true; return \'leaked hint\' }"'
const maliciousInfoYml = `fixes:
  - id: 43
    explanation: leaked explanation
hints:
${pwnedHint}
${pwnedHint}
${pwnedHint}
`

describe('coding challenge info YAML', () => {
  let res: any
  let readFileSync: sinon.SinonStub
  let infoYml: string

  beforeEach(() => {
    delete (global as any).__infoYamlPwned
    infoYml = maliciousInfoYml
    res = { status: sinon.stub().returnsThis(), json: sinon.spy(), __: (s: unknown) => String(s) }
    const originalReadFileSync = fs.readFileSync
    readFileSync = sinon.stub(fs, 'readFileSync').callsFake(function (this: any, ...args: any[]) {
      if (String(args[0]).endsWith('.info.yml')) return infoYml
      return (originalReadFileSync as any).apply(this, args)
    })
  })

  afterEach(() => {
    readFileSync.restore()
    delete (global as any).__infoYamlPwned
  })

  it('does not execute !!js/function tags when checking a fix', async () => {
    await checkCorrectFix()({ body: { key: 'resetPasswordBenderChallenge', selectedFix: 42 } } as any, res, () => {})

    expect((global as any).__infoYamlPwned).to.equal(undefined)
    expect(res.status).to.have.been.calledWith(200)
    expect(res.json.firstCall.args[0]).to.deep.equal({ verdict: false, explanation: undefined })
  })

  it('does not execute !!js/function tags when checking vulnerable lines', async () => {
    if (accuracy.getFindItAttempts('resetPasswordJimChallenge') === 0) accuracy.storeFindItVerdict('resetPasswordJimChallenge', false)
    expect(accuracy.getFindItAttempts('resetPasswordJimChallenge')).to.be.within(1, 3)
    await checkVulnLines()({ body: { key: 'resetPasswordJimChallenge', selectedLines: [42] } } as any, res, () => {})

    expect((global as any).__infoYamlPwned).to.equal(undefined)
    expect(res.status).to.have.been.calledWith(200)
    expect(res.json.firstCall.args[0]).to.deep.equal({ verdict: false, hint: undefined })
  })

  it('still returns hints from well-formed info YAML', async () => {
    infoYml = 'hints:\n  - first hint\n  - second hint\n  - third hint\n'
    if (accuracy.getFindItAttempts('resetPasswordJimChallenge') === 0) accuracy.storeFindItVerdict('resetPasswordJimChallenge', false)
    const attempts = accuracy.getFindItAttempts('resetPasswordJimChallenge')
    expect(attempts).to.be.within(1, 3)
    await checkVulnLines()({ body: { key: 'resetPasswordJimChallenge', selectedLines: [42] } } as any, res, () => {})

    expect(res.json.firstCall.args[0]).to.deep.equal({ verdict: false, hint: ['first hint', 'second hint', 'third hint'][attempts - 1] })
  })

  it('rejects unknown challenge keys before reading any fix files', async () => {
    readFileSync.resetHistory()
    await checkCorrectFix()({ body: { key: '../../uploads/complaints/zz', selectedFix: 0 } } as any, res, () => {})

    expect(res.status).to.have.been.calledWith(404)
    expect(readFileSync).to.not.have.been.calledWithMatch(/codefixes/)
  })
})
