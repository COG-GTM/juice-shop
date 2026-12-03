/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { getVideo } from '../../routes/videoHandler'

const expect = chai.expect
chai.use(sinonChai)

describe('videoHandler', () => {
  let res: any
  let createReadStream: sinon.SinonStub

  beforeEach(() => {
    sinon.stub(fs, 'statSync').returns({ size: 1000 } as any)
    createReadStream = sinon.stub(fs, 'createReadStream').returns({ pipe: sinon.spy() } as any)
    res = { writeHead: sinon.spy(), end: sinon.spy() }
  })

  afterEach(() => {
    sinon.restore()
  })

  it('should serve a regular byte range', () => {
    getVideo()({ headers: { range: 'bytes=100-199' } } as any, res)
    expect(res.writeHead).to.have.been.calledWith(206, sinon.match({ 'Content-Range': 'bytes 100-199/1000', 'Content-Length': 100 }))
    expect(createReadStream).to.have.been.calledWith(sinon.match.string, { start: 100, end: 199 })
  })

  it('should serve the last bytes of the file for a suffix range', () => {
    getVideo()({ headers: { range: 'bytes=-200' } } as any, res)
    expect(res.writeHead).to.have.been.calledWith(206, sinon.match({ 'Content-Range': 'bytes 800-999/1000', 'Content-Length': 200 }))
  })

  it('should clamp a range end beyond the file size', () => {
    getVideo()({ headers: { range: 'bytes=900-5000' } } as any, res)
    expect(res.writeHead).to.have.been.calledWith(206, sinon.match({ 'Content-Range': 'bytes 900-999/1000', 'Content-Length': 100 }))
  })

  it('should respond with 416 for a range starting beyond the file size', () => {
    getVideo()({ headers: { range: 'bytes=2000-' } } as any, res)
    expect(res.writeHead).to.have.been.calledWith(416, { 'Content-Range': 'bytes */1000' })
    expect(createReadStream).to.have.callCount(0)
  })

  it('should respond with 416 for a malformed range', () => {
    getVideo()({ headers: { range: 'bytes=abc' } } as any, res)
    expect(res.writeHead).to.have.been.calledWith(416, { 'Content-Range': 'bytes */1000' })
  })

  it('should respond with 416 for a malformed range start with a numeric end', () => {
    getVideo()({ headers: { range: 'bytes=abc-100' } } as any, res)
    expect(res.writeHead).to.have.been.calledWith(416, { 'Content-Range': 'bytes */1000' })
  })
})
