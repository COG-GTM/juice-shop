/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import chai from 'chai'
import sinon from 'sinon'
import logger from '../../lib/logger'
import { safeLoad, parseCodingChallengeInfo, loadCodingChallengeInfos, getCodingChallengeInfo } from '../../lib/yaml'
import { checkCorrectFix } from '../../routes/vulnCodeFixes'

const expect = chai.expect

const maliciousFixesYaml = `fixes:
  find: !!js/function >
    function () { global.yamlPayloadExecuted = true; return { explanation: 'pwned' } }
`

describe('yaml', () => {
  afterEach(() => {
    delete (global as any).yamlPayloadExecuted
  })

  describe('safeLoad', () => {
    it('should parse plain YAML documents', () => {
      expect(safeLoad('a: 1\nb: [x, y]')).to.deep.equal({ a: 1, b: ['x', 'y'] })
    })

    it('should reject !!js/function tags', () => {
      expect(() => safeLoad(maliciousFixesYaml)).to.throw(/unknown tag/)
      expect((global as any).yamlPayloadExecuted).to.equal(undefined)
    })

    it('should reject !!js/undefined and !!js/regexp tags', () => {
      expect(() => safeLoad('a: !!js/undefined ""')).to.throw(/unknown tag/)
      expect(() => safeLoad('a: !!js/regexp /x/')).to.throw(/unknown tag/)
    })

    it('should not let a toJSON function survive into JSON.stringify', () => {
      expect(() => JSON.stringify(safeLoad('toJSON: !!js/function "function () { global.yamlPayloadExecuted = true }"'))).to.throw(/unknown tag/)
      expect((global as any).yamlPayloadExecuted).to.equal(undefined)
    })

    it('should reject documents exceeding the maximum length', () => {
      expect(() => safeLoad('a: 1234567890', { maxLength: 5 })).to.throw(/maximum allowed length/)
    })
  })

  describe('parseCodingChallengeInfo', () => {
    it('should treat an empty or comment-only info file as having no fixes or hints', () => {
      expect(parseCodingChallengeInfo('')).to.deep.equal({ fixes: [] })
      expect(parseCodingChallengeInfo('# nothing here')).to.deep.equal({ fixes: [] })
    })

    it('should accept well-formed coding challenge info', () => {
      expect(parseCodingChallengeInfo('fixes:\n  - id: 1\n    explanation: "x"\nhints:\n  - "h"')).to.deep.equal({
        fixes: [{ id: 1, explanation: 'x' }],
        hints: ['h']
      })
    })

    it('should default missing fixes to an empty list and leave missing hints undefined', () => {
      expect(parseCodingChallengeInfo('{}')).to.deep.equal({ fixes: [] })
      expect(parseCodingChallengeInfo('hints: null')).to.deep.equal({ fixes: [] })
    })

    it('should reject fixes that are not a list of { id, explanation }', () => {
      expect(() => parseCodingChallengeInfo('fixes:\n  find: "x"')).to.throw(/"fixes" must be a list/)
      expect(() => parseCodingChallengeInfo('fixes:\n  - id: "1"\n    explanation: "x"')).to.throw(/"fixes" must be a list/)
      expect(() => parseCodingChallengeInfo('fixes:\n  - id: 1\n    explanation: 42')).to.throw(/"fixes" must be a list/)
    })

    it('should reject hints that are not a list of strings', () => {
      expect(() => parseCodingChallengeInfo('hints:\n  - id: 1')).to.throw(/"hints" must be a list of strings/)
    })

    it('should reject non-mapping documents', () => {
      expect(() => parseCodingChallengeInfo('- 1')).to.throw(/expected a mapping/)
    })
  })

  describe('loadCodingChallengeInfos', () => {
    let dir: string

    beforeEach(() => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), 'codefixes-'))
    })

    afterEach(() => {
      fs.rmSync(dir, { recursive: true, force: true })
    })

    it('should log a skipped info file on a single line', () => {
      fs.writeFileSync(path.join(dir, 'forged.info.yml'), maliciousFixesYaml)
      const warn = sinon.stub(logger, 'warn')
      try {
        loadCodingChallengeInfos(dir)
        expect(warn.calledOnce).to.equal(true)
        expect(warn.firstCall.args[0]).to.not.match(/[\r\n]/)
      } finally {
        warn.restore()
      }
    })

    it('should skip an info file with a !!js/function "fixes.find" without running it and still load the others', () => {
      fs.writeFileSync(path.join(dir, 'weakPasswordChallenge.info.yml'), maliciousFixesYaml)
      fs.writeFileSync(path.join(dir, 'someChallenge.info.yml'), 'fixes:\n  - id: 1\n    explanation: "x"')
      const infos = loadCodingChallengeInfos(dir)
      expect([...infos.keys()]).to.deep.equal(['someChallenge'])
      expect((global as any).yamlPayloadExecuted).to.equal(undefined)
    })

    it('should return no infos when the directory does not exist', () => {
      expect(loadCodingChallengeInfos(path.join(dir, 'missing')).size).to.equal(0)
    })

    it('should index info files by challenge key', () => {
      fs.writeFileSync(path.join(dir, 'someChallenge.info.yml'), 'fixes:\n  - id: 1\n    explanation: "x"')
      fs.writeFileSync(path.join(dir, 'someChallenge_1_correct.ts'), '')
      const infos = loadCodingChallengeInfos(dir)
      expect([...infos.keys()]).to.deep.equal(['someChallenge'])
      expect(infos.get('someChallenge')?.fixes[0].explanation).to.equal('x')
    })
  })

  describe('getCodingChallengeInfo', () => {
    it('should load all shipped coding challenge info files', () => {
      const shippedInfoFiles = fs.readdirSync('./data/static/codefixes').filter(file => file.endsWith('.info.yml'))
      expect(loadCodingChallengeInfos().size).to.equal(shippedInfoFiles.length)
      expect(getCodingChallengeInfo('weakPasswordChallenge')?.fixes).to.have.length(4)
    })

    it('should not resolve keys outside the known info files', () => {
      expect(getCodingChallengeInfo('../../config/default')).to.equal(undefined)
      expect(getCodingChallengeInfo('__proto__')).to.equal(undefined)
    })
  })

  describe('checkCorrectFix', () => {
    it('should return the explanation of the selected fix from the parsed info file', async () => {
      let body: any
      const req: any = { body: { key: 'weakPasswordChallenge', selectedFix: 3 } }
      const res: any = {
        __: (s: string) => s,
        status: () => res,
        json: (b: unknown) => { body = b }
      }
      await checkCorrectFix()(req, res, () => {})
      expect(body.explanation).to.equal(getCodingChallengeInfo('weakPasswordChallenge')?.fixes[3].explanation)
    })
  })
})
