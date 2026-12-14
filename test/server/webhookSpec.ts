/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import * as webhook from '../../lib/webhook'
import { type AddressInfo } from 'node:net'
import http from 'node:http'
import chai from 'chai'
import sinon from 'sinon'
import logger from '../../lib/logger'
const expect = chai.expect

describe('webhook', () => {
  const challenge = {
    key: 'key',
    name: 'name',
    difficulty: 1
  }

  describe('notify', () => {
    it('ignores errors where no webhook URL is provided via environment variable', async () => {
      try {
        await webhook.notify(challenge)
      } catch (error) {
        chai.assert.fail('webhook.notify should not throw an error when no webhook URL is provided')
      }
    })

    it('fails when supplied webhook is not a valid URL', async () => {
      try {
        await webhook.notify(challenge, 0, 0, 0, 'localhorst?secret=s3cr3t')
        chai.assert.fail('Expected error was not thrown')
      } catch (error) {
        expect((error as Error).message).to.equal('Webhook URL is not a valid URL')
      }
    })

    it('fails without exposing credentials or query secrets of the webhook URL', async () => {
      try {
        await webhook.notify(challenge, 0, 0, 0, 'https://user:webhook-password@localhost/hook?token=webhook-query-secret')
        chai.assert.fail('Expected error was not thrown')
      } catch (error) {
        expect((error as Error).message).to.not.include('webhook-password')
        expect((error as Error).message).to.not.include('webhook-query-secret')
      }
    })

    it('submits POST with payload to existing URL', async () => {
      const server = http.createServer((req, res) => {
        res.statusCode = 200
        res.end('OK')
      })

      await new Promise<void>((resolve) => server.listen(0, resolve))

      const port = (server.address() as AddressInfo)?.port
      const url = `http://localhost:${port}`

      try {
        await webhook.notify(challenge, 0, 0, 0, url)
      } finally {
        server.close()
      }
    })
  })

  it('does not log the query string of the webhook URL', async () => {
    const server = http.createServer((req, res) => {
      res.statusCode = 200
      res.end('OK')
    })
    await new Promise<void>((resolve) => server.listen(0, resolve))
    const port = (server.address() as AddressInfo)?.port
    const info = sinon.stub(logger, 'info')

    try {
      await webhook.notify(challenge, 0, 0, 0, `http://localhost:${port}/hook?token=webhook-query-secret`)
      expect(info.called).to.equal(true)
      expect(info.args.flat().join(' ')).to.not.include('webhook-query-secret')
    } finally {
      info.restore()
      server.close()
    }
  })
})
