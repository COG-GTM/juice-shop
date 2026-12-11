/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import path from 'node:path'
import chai from 'chai'
import { challenges } from '../../data/datacache'
import { type Challenge } from 'data/types'
import { checkUploadSize, checkFileType, handleYamlUpload, handleZipFileUpload } from '../../routes/fileUpload'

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
      res = { status: () => ({ end () {} }) }
    })

    afterEach(() => {
      delete (globalThis as any).yamlRceProbe
    })

    it('should not execute JavaScript functions embedded via YAML tags', () => {
      req.file = {
        originalname: 'exploit.yml',
        buffer: Buffer.from('toJSON: !!js/function >\n  function () { globalThis.yamlRceProbe = true; return "pwned" }\n')
      }
      let error: Error | undefined

      handleYamlUpload(req, res, (err: any) => { error = err })

      expect((globalThis as any).yamlRceProbe).to.equal(undefined)
      expect(error?.message).to.not.contain('pwned')
      expect(error?.message).to.contain('unknown tag')
    })

    it('should still parse plain YAML data', () => {
      req.file = { originalname: 'complaint.yml', buffer: Buffer.from('complaint: broken juice\n') }
      let error: Error | undefined

      handleYamlUpload(req, res, (err: any) => { error = err })

      expect(error?.message).to.contain('{"complaint":"broken juice"}')
    })
  })

  describe('handleZipFileUpload', () => {
    const escapedFile = path.resolve('zipSlipProbe.txt')
    const containedFile = path.resolve('uploads/complaints/zipSlipLegit.txt')

    beforeEach(() => {
      challenges.fileWriteChallenge = { solved: true, save } as unknown as Challenge
      res = { status: () => ({ end () {} }) }
    })

    afterEach(() => {
      fs.rmSync(escapedFile, { force: true })
      fs.rmSync(containedFile, { force: true })
    })

    it('should not extract zip entries outside of uploads/complaints', async () => {
      req.file = { originalname: 'zipSlip.zip', buffer: fs.readFileSync('test/files/zipSlip.zip') }

      handleZipFileUpload(req, res, (err: any) => { if (err) throw err })

      for (let i = 0; i < 50 && !fs.existsSync(containedFile); i++) {
        await new Promise(resolve => setTimeout(resolve, 100))
      }
      await new Promise(resolve => setTimeout(resolve, 200))

      expect(fs.existsSync(containedFile)).to.equal(true)
      expect(fs.existsSync(escapedFile)).to.equal(false)
    })
  })
})
