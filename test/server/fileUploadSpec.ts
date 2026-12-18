/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import sinon from 'sinon'
import config from 'config'
import { challenges } from '../../data/datacache'
import { type Challenge } from 'data/types'
import { checkUploadSize, checkFileType, handleXmlUpload, handleYamlUpload } from '../../routes/fileUpload'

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

  describe('B2B complaint upload parsers', () => {
    const deprecatedMessage = (filename: string) => 'B2B customer complaints via file upload have been deprecated for security reasons (' + filename + ')'
    let errors: Error[]
    let next: any
    let configStub: sinon.SinonStub | undefined

    beforeEach(() => {
      errors = []
      next = (err?: Error) => { if (err) errors.push(err) }
      res = { status: () => res, end: () => {} }
      challenges.deprecatedInterfaceChallenge = { solved: false, save } as unknown as Challenge
      challenges.xxeFileDisclosureChallenge = { solved: false, save, disabledEnv: 'Docker;Heroku;Gitpod' } as unknown as Challenge
      challenges.xxeDosChallenge = { solved: false, save, disabledEnv: 'Docker;Heroku;Gitpod' } as unknown as Challenge
      challenges.yamlBombChallenge = { solved: false, save, disabledEnv: 'Docker;Heroku;Gitpod' } as unknown as Challenge
    })

    afterEach(() => {
      configStub?.restore()
      configStub = undefined
      delete (global as any).juiceShopYamlFunctionExecuted
    })

    function setSafetyMode (safetyMode: 'enabled' | 'disabled') {
      configStub = sinon.stub(config, 'get').callThrough()
      configStub.withArgs('challenges.safetyMode').returns(safetyMode)
    }

    it('should not parse YAML uploads when "yamlBombChallenge" is disabled by safety mode', () => {
      setSafetyMode('enabled')
      req.file = { originalname: 'complaint.yml', buffer: Buffer.from('secret: parsed') }

      handleYamlUpload(req, res, next)

      expect(errors.map(e => e.message)).to.deep.equal([deprecatedMessage('complaint.yml')])
    })

    it('should not parse XML uploads when XXE challenges are disabled by safety mode', () => {
      setSafetyMode('enabled')
      req.file = { originalname: 'complaint.xml', buffer: Buffer.from('<?xml version="1.0"?><secret>parsed</secret>') }

      handleXmlUpload(req, res, next)

      expect(errors.map(e => e.message)).to.deep.equal([deprecatedMessage('complaint.xml')])
    })

    it('should not execute !!js/function values from uploaded YAML', () => {
      setSafetyMode('disabled')
      req.file = { originalname: 'order.yml', buffer: Buffer.from('toJSON: !!js/function "function () { global.juiceShopYamlFunctionExecuted = true; return \'executed\' }"') }

      handleYamlUpload(req, res, next)

      expect((global as any).juiceShopYamlFunctionExecuted).to.equal(undefined)
      expect(errors).to.have.lengthOf(1)
      expect(errors[0].message).to.contain('unknown tag')
    })

    it('should still parse plain YAML uploads when "yamlBombChallenge" is enabled', () => {
      setSafetyMode('disabled')
      req.file = { originalname: 'complaint.yml', buffer: Buffer.from('foo: bar') }

      handleYamlUpload(req, res, next)

      expect(errors).to.have.lengthOf(1)
      expect(errors[0].message).to.contain('{"foo":"bar"}')
    })
  })
})
