/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { z } from 'zod'
import { chat } from '../../routes/chat'

const expect = chai.expect
chai.use(sinonChai)

describe('chat', () => {
  it('rejects oversized messages arrays with HTTP 400 before invoking streamText', async () => {
    const req: any = {
      body: { messages: Array(101).fill(0) },
      headers: {},
      cookies: {}
    }
    const jsonSpy = sinon.spy()
    const statusStub = sinon.stub().returns({ json: jsonSpy })
    const res: any = {
      status: statusStub,
      setHeader: sinon.spy(),
      flushHeaders: sinon.spy()
    }

    await chat()(req, res)

    expect(statusStub).to.have.been.calledOnceWith(400)
    expect(jsonSpy).to.have.been.calledOnceWith({ error: 'Invalid or oversized messages array' })
    expect(res.flushHeaders.called).to.equal(false)
  })

  it('rejects non-array messages payloads with HTTP 400', async () => {
    const req: any = {
      body: { messages: 'not-an-array' },
      headers: {},
      cookies: {}
    }
    const jsonSpy = sinon.spy()
    const statusStub = sinon.stub().returns({ json: jsonSpy })
    const res: any = {
      status: statusStub,
      setHeader: sinon.spy(),
      flushHeaders: sinon.spy()
    }

    await chat()(req, res)

    expect(statusStub).to.have.been.calledOnceWith(400)
    expect(res.flushHeaders.called).to.equal(false)
  })

  it('rejects messages with oversized nested content arrays with HTTP 400', async () => {
    const req: any = {
      body: { messages: [{ role: 'user', content: Array(51).fill(0) }] },
      headers: {},
      cookies: {}
    }
    const jsonSpy = sinon.spy()
    const statusStub = sinon.stub().returns({ json: jsonSpy })
    const res: any = {
      status: statusStub,
      setHeader: sinon.spy(),
      flushHeaders: sinon.spy()
    }

    await chat()(req, res)

    expect(statusStub).to.have.been.calledOnceWith(400)
    expect(jsonSpy).to.have.been.calledOnceWith({ error: 'Invalid or oversized messages array' })
    expect(res.flushHeaders.called).to.equal(false)
  })

  it('uses a zod version patched against CVE-2023-54404 for constrained arrays', () => {
    const schema = z.array(z.string()).max(5)
    const result = schema.safeParse(Array(10000).fill(0))
    expect(result.success).to.equal(false)
    if (!result.success) {
      expect(result.error.issues.length).to.be.lessThan(10)
    }
  })
})
