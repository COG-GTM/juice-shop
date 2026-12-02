/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import os from 'node:os'
import fs from 'node:fs'
import path from 'node:path'
import sinon from 'sinon'
import chai from 'chai'
import { challenges } from '../../data/datacache'
import { type Challenge } from 'data/types'
import { checkUploadSize, checkFileType, handleZipFileUpload } from '../../routes/fileUpload'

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

  describe('handleZipFileUpload', () => {
    const emptyZip = Buffer.concat([Buffer.from([0x50, 0x4b, 0x05, 0x06]), Buffer.alloc(18)])

    it('should not use the uploaded file name for the temp file and should clean it up', (done) => {
      challenges.fileWriteChallenge = { solved: false, save } as unknown as Challenge
      const originalname = 'a'.repeat(300) + '.zip'
      req.file = { originalname, buffer: emptyZip }
      res = { status: () => ({ end: () => {} }) }
      const rm = sinon.spy(fs, 'rm')
      let nextError: unknown

      handleZipFileUpload(req, res, (err?: unknown) => { nextError = err })

      const deadline = Date.now() + 2000
      const check = () => {
        const tempDir = rm.args.map(args => String(args[0])).find(dir => path.basename(dir).startsWith('juice-shop-zip-'))
        if ((tempDir !== undefined && !fs.existsSync(tempDir)) || Date.now() > deadline) {
          rm.restore()
          try {
            expect(nextError).to.equal(undefined)
            expect(tempDir).to.not.equal(undefined)
            expect(fs.existsSync(String(tempDir))).to.equal(false)
            expect(fs.existsSync(path.join(os.tmpdir(), originalname))).to.equal(false)
            done()
          } catch (e) {
            done(e)
          }
        } else {
          setTimeout(check, 20)
        }
      }
      setTimeout(check, 20)
    })

    describe('should pass staging errors to next() without responding', () => {
      ['mkdtemp', 'writeFile'].forEach(fn => {
        it(`when fs.${fn} fails`, (done) => {
          challenges.fileWriteChallenge = { solved: false, save } as unknown as Challenge
          req.file = { originalname: 'test.zip', buffer: emptyZip }
          const end = sinon.spy()
          const status = sinon.stub().returns({ end })
          res = { status }
          const error = new Error(`${fn} failed`)
          let stagedFile: string | undefined
          const stub = sinon.stub(fs, fn as 'mkdtemp').callsFake((...args: any[]) => {
            if (fn === 'writeFile') stagedFile = String(args[0])
            args[args.length - 1](error)
          })
          const nextErrors: unknown[] = []

          handleZipFileUpload(req, res, (err?: unknown) => {
            stub.restore()
            nextErrors.push(err)
            setTimeout(() => {
              try {
                expect(nextErrors).to.deep.equal([error])
                expect(status.called).to.equal(false)
                expect(end.called).to.equal(false)
                if (fn === 'writeFile') {
                  expect(stagedFile).to.not.equal(undefined)
                  expect(fs.existsSync(path.dirname(String(stagedFile)))).to.equal(false)
                }
                done()
              } catch (e) {
                done(e)
              }
            }, 50)
          })
        })
      })
    })
  })
})
