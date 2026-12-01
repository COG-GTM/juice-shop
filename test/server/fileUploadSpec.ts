/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import sinon from 'sinon'
import config from 'config'
import { challenges } from '../../data/datacache'
import { type Challenge } from 'data/types'
import { checkUploadSize, checkFileType, handleYamlUpload } from '../../routes/fileUpload'

const expect = chai.expect

describe('fileUpload', () => {
  let req: any
  let res: any
  let save: any

  beforeEach(() => {
    req = { file: { originalname: '' } }
    res = {}
    save = () => ({
      then () { }
    })
  })

  describe('should not solve "uploadSizeChallenge" when file size is', () => {
    const sizes = [0, 1, 100, 1000, 10000, 99999, 100000]
    sizes.forEach(size => {
      it(`${size} bytes`, () => {
        challenges.uploadSizeChallenge = { solved: false, save } as unknown as Challenge
        req.file.size = size

        checkUploadSize(req, res, () => {})

        expect(challenges.uploadSizeChallenge.solved).to.equal(false)
      })
    })
  })

  it('should solve "uploadSizeChallenge" when file size exceeds 100000 bytes', () => {
    challenges.uploadSizeChallenge = { solved: false, save } as unknown as Challenge
    req.file.size = 100001

    checkUploadSize(req, res, () => {})

    expect(challenges.uploadSizeChallenge.solved).to.equal(true)
  })

  it('should solve "uploadTypeChallenge" when file type is not PDF', () => {
    challenges.uploadTypeChallenge = { solved: false, save } as unknown as Challenge
    req.file.originalname = 'hack.exe'

    checkFileType(req, res, () => {})

    expect(challenges.uploadTypeChallenge.solved).to.equal(true)
  })

  it('should not solve "uploadTypeChallenge" when file type is PDF', () => {
    challenges.uploadTypeChallenge = { solved: false, save } as unknown as Challenge
    req.file.originalname = 'hack.pdf'

    checkFileType(req, res, () => {})

    expect(challenges.uploadTypeChallenge.solved).to.equal(false)
  })

  describe('handleYamlUpload', () => {
    const { deprecatedInterfaceChallenge, yamlBombChallenge } = challenges

    afterEach(() => {
      challenges.deprecatedInterfaceChallenge = deprecatedInterfaceChallenge
      challenges.yamlBombChallenge = yamlBombChallenge
    })

    beforeEach(() => {
      challenges.deprecatedInterfaceChallenge = { solved: true, save } as unknown as Challenge
      challenges.yamlBombChallenge = { solved: true, save } as unknown as Challenge
      res = { status: () => res, end: () => {} }
    })

    it('should not construct or invoke !!js/function values from uploaded YAML', () => {
      (globalThis as any).yamlFunctionInvoked = false
      req.file = { originalname: 'complaint.yml', buffer: Buffer.from('toJSON: !!js/function "function () { globalThis.yamlFunctionInvoked = true; return \'pwned\' }"') }
      let error: Error | undefined

      handleYamlUpload(req, res, (err?: unknown) => { error = err as Error })

      expect((globalThis as any).yamlFunctionInvoked).to.equal(false)
      expect(error?.message).to.contain('unknown tag')
      delete (globalThis as any).yamlFunctionInvoked
    })

    for (const tag of ['!!js/undefined ""', '!!js/regexp /pwned/']) {
      it(`should reject ${tag.split(' ')[0]} tags from uploaded YAML`, () => {
        req.file = { originalname: 'complaint.yml', buffer: Buffer.from(`value: ${tag}`) }
        let error: Error | undefined

        handleYamlUpload(req, res, (err?: unknown) => { error = err as Error })

        expect(error?.message).to.contain('unknown tag')
      })
    }

    it('should not echo the offending YAML source in parse errors', () => {
      req.file = { originalname: 'complaint.yml', buffer: Buffer.from('toJSON: !!js/function \'function(){ return 42 }\'') }
      let error: Error | undefined

      handleYamlUpload(req, res, (err?: unknown) => { error = err as Error })

      expect(error?.message).to.contain('unknown tag')
      expect(error?.message).to.not.contain('42')
    })

    it('should still echo plain YAML content in the deprecation error', () => {
      req.file = { originalname: 'complaint.yml', buffer: Buffer.from('message: hello') }
      let error: Error | undefined

      handleYamlUpload(req, res, (err?: unknown) => { error = err as Error })

      expect(error?.message).to.contain('{"message":"hello"}')
    })

    it('should not parse uploaded YAML when safety mode disables yamlBombChallenge', () => {
      challenges.deprecatedInterfaceChallenge = { solved: false, save } as unknown as Challenge
      challenges.yamlBombChallenge = { solved: true, save, disabledEnv: ['Docker', 'Heroku', 'Gitpod'] } as unknown as Challenge
      const configGet = sinon.stub(config, 'get').callsFake((key: string) => key === 'challenges.safetyMode' ? 'enabled' : configGet.wrappedMethod.call(config, key))
      try {
        (globalThis as any).yamlFunctionInvoked = false
        req.file = { originalname: 'complaint.yml', buffer: Buffer.from('message: hello\ntoJSON: !!js/function "function () { globalThis.yamlFunctionInvoked = true; return 42 }"') }
        let error: Error | undefined

        handleYamlUpload(req, res, (err?: unknown) => { error = err as Error })

        expect((globalThis as any).yamlFunctionInvoked).to.equal(false)
        expect(error?.message).to.equal('B2B customer complaints via file upload have been deprecated for security reasons (complaint.yml)')
        expect(challenges.deprecatedInterfaceChallenge.solved).to.equal(true)
      } finally {
        configGet.restore()
        delete (globalThis as any).yamlFunctionInvoked
      }
    })
  })
})
