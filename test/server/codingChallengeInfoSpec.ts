/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import sinon from 'sinon'
import sinonChai from 'sinon-chai'
import fs from 'node:fs'
import { loadCodingChallengeInfo, parseCodingChallengeInfo } from '../../lib/codingChallengeInfo'

const expect = chai.expect
chai.use(sinonChai)

describe('codingChallengeInfo', () => {
  describe('parseCodingChallengeInfo', () => {
    it('should parse well-formed challenge info', () => {
      expect(parseCodingChallengeInfo('fixes:\n  - id: 1\n    explanation: "Expl"\nhints:\n  - "Hint"\n')).to.deep.equal({
        fixes: [{ id: 1, explanation: 'Expl' }],
        hints: ['Hint']
      })
    })

    it('should reject JavaScript function tags', () => {
      const payload = 'fixes: !!js/function "function () { global.pwned = true }"\nhints: []\n'
      expect(() => parseCodingChallengeInfo(payload)).to.throw(/unknown tag/)
      expect((global as any).pwned).to.equal(undefined)
    })

    it('should reject JavaScript regexp and undefined tags', () => {
      expect(() => parseCodingChallengeInfo('hints: [!!js/regexp /x/]\n')).to.throw(/unknown tag/)
      expect(() => parseCodingChallengeInfo('hints: [!!js/undefined ""]\n')).to.throw(/unknown tag/)
    })

    it('should return null when the document is not a mapping', () => {
      expect(parseCodingChallengeInfo('- a\n- b\n')).to.equal(null)
      expect(parseCodingChallengeInfo('just a string')).to.equal(null)
    })

    it('should return null for a non-plain-object document such as a timestamp', () => {
      expect(parseCodingChallengeInfo('2026-12-01 10:00:00\n')).to.equal(null)
    })

    it('should drop a section that is not an array of the expected shape', () => {
      expect(parseCodingChallengeInfo('fixes:\n  find: 1\nhints:\n  - "Hint"\n')).to.deep.equal({ fixes: [], hints: ['Hint'] })
      expect(parseCodingChallengeInfo('fixes:\n  - id: 1\n    explanation: "Expl"\nhints: "Hint"\n')).to.deep.equal({ fixes: [{ id: 1, explanation: 'Expl' }], hints: undefined })
    })

    it('should keep the valid section when the other has entries of the wrong shape', () => {
      expect(parseCodingChallengeInfo('fixes:\n  - id: "1"\n    explanation: "Expl"\nhints:\n  - "Hint"\n')).to.deep.equal({ fixes: [], hints: ['Hint'] })
      expect(parseCodingChallengeInfo('fixes:\n  - id: 1\n    explanation: "Expl"\nhints:\n  - id: 1\n')).to.deep.equal({ fixes: [{ id: 1, explanation: 'Expl' }], hints: [''] })
    })

    it('should default missing fixes to an empty array and leave missing hints undefined', () => {
      expect(parseCodingChallengeInfo('other: 1\n')).to.deep.equal({ fixes: [], hints: undefined })
    })

    it('should drop only invalid fix entries and blank out only invalid hint entries', () => {
      const content = 'fixes:\n  - id: 1\n    explanation: "One"\n  - id: 2\n  - id: 3\n    explanation: "Three"\nhints:\n  - "First"\n  - null\n  - "Third"\n'
      expect(parseCodingChallengeInfo(content)).to.deep.equal({
        fixes: [{ id: 1, explanation: 'One' }, { id: 3, explanation: 'Three' }],
        hints: ['First', '', 'Third']
      })
    })

    it('should keep an explicitly empty hints list', () => {
      expect(parseCodingChallengeInfo('fixes: []\nhints: []\n')).to.deep.equal({ fixes: [], hints: [] })
    })
  })

  describe('loadCodingChallengeInfo', () => {
    afterEach(() => {
      sinon.restore()
    })

    it('should return null and not touch the file system for keys with path characters', () => {
      const existsSync = sinon.spy(fs, 'existsSync')
      expect(loadCodingChallengeInfo('../../config/default')).to.equal(null)
      expect(existsSync).to.have.callCount(0)
    })

    it('should return null when the info file contains a JavaScript function tag', () => {
      sinon.stub(fs, 'existsSync').returns(true)
      sinon.stub(fs, 'readFileSync').returns('fixes:\n  find: !!js/function "function () { return 1 }"\n')
      expect(loadCodingChallengeInfo('loginAdminChallenge')).to.equal(null)
    })

    it('should load every shipped coding challenge info file with fixes and hints', () => {
      const keys = fs.readdirSync('data/static/codefixes')
        .filter(file => file.endsWith('.info.yml'))
        .map(file => file.replace('.info.yml', ''))
      expect(keys.length).to.be.greaterThan(0)
      for (const key of keys) {
        const info = loadCodingChallengeInfo(key)
        expect(info, `Info file of ${key} could not be parsed`).to.not.equal(null)
        expect(info?.fixes.length, `Info file of ${key} has no fix explanations`).to.be.greaterThan(0)
        expect(info?.hints?.length, `Info file of ${key} has no hints`).to.be.greaterThan(0)
      }
    })
  })
})
