/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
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
    beforeEach(() => {
      challenges.deprecatedInterfaceChallenge = { solved: true, save } as unknown as Challenge
      challenges.yamlBombChallenge = { solved: true, save } as unknown as Challenge
      res = { status: () => res, end: () => {} }
    })

    afterEach(() => {
      delete (global as any).yamlFunctionExecuted
    })

    it('should reject a !!js/function toJSON payload without executing it', () => {
      req.file = {
        originalname: 'order.yml',
        buffer: Buffer.from('toJSON: !!js/function "function () { global.yamlFunctionExecuted = true; return [\'yaml\', \'executed\'].join(\'-\') }"')
      }
      let error: Error | undefined

      handleYamlUpload(req, res, (err?: Error) => { error = err })

      expect((global as any).yamlFunctionExecuted).to.equal(undefined)
      expect(error?.message).to.contain('unknown tag')
      expect(error?.message).to.not.contain('yaml-executed')
    })

    it('should still echo plain YAML content in the deprecation error', () => {
      req.file = { originalname: 'order.yaml', buffer: Buffer.from('complaint: broken juicer') }
      let error: Error | undefined

      handleYamlUpload(req, res, (err?: Error) => { error = err })

      expect(error?.message).to.contain('{"complaint":"broken juicer"}')
    })
  })
})
