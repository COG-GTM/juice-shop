/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import * as http from 'http'
import * as net from 'node:net'
import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import * as security from '../../lib/insecurity'
import * as db from '../../data/mongodb'

const MOCK_LLM_PORT = 43210

let app: Express
let token: string
let mockServer: http.Server
let onLlmRequest: (req: http.IncomingMessage, body: string, res: http.ServerResponse) => void = (_req, _body, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' })
  res.end('{}')
}

function sseData (obj: object): string {
  return `data: ${JSON.stringify(obj)}\n\n`
}

function contentChunk (content: string): object {
  return {
    id: 'chatcmpl-test',
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model: 'test-model',
    choices: [{ index: 0, delta: { content }, finish_reason: null }]
  }
}

function toolCallChunk (id: string, name: string, args: string): object {
  return {
    id: 'chatcmpl-test',
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model: 'test-model',
    choices: [{
      index: 0,
      delta: {
        tool_calls: [{ index: 0, id, type: 'function', function: { name, arguments: args } }]
      },
      finish_reason: null
    }]
  }
}

function finishChunk (reason: string = 'stop'): object {
  return {
    id: 'chatcmpl-test',
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model: 'test-model',
    choices: [{ index: 0, delta: {}, finish_reason: reason }]
  }
}

function sendSSE (res: http.ServerResponse, chunks: object[]): void {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'close'
  })
  for (const chunk of chunks) {
    res.write(sseData(chunk))
  }
  res.write('data: [DONE]\n\n')
  res.end()
}

before(async () => {
  await new Promise<void>((resolve) => {
    mockServer = http.createServer((req, res) => {
      let body = ''
      req.on('data', (chunk: Buffer) => { body += chunk.toString() })
      req.on('end', () => {
        onLlmRequest(req, body, res)
      })
    })
    mockServer.keepAliveTimeout = 0
    mockServer.listen(MOCK_LLM_PORT, resolve)
  })
  const result = await createTestApp()
  app = result.app
  token = await registeredUserToken('chatbot-tester@juice-sh.op')
}, { timeout: 60000 })

async function registeredUserToken (email: string): Promise<string> {
  const password = crypto.randomUUID()
  await register(app, { email, password })
  return (await login(app, { email, password })).token
}

function authed (userToken: string = token) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${userToken}` }
}

function toolResultOf (body: string): string {
  const toolMsg = JSON.parse(body).messages.find((m: { role: string }) => m.role === 'tool')
  return typeof toolMsg?.content === 'string' ? toolMsg.content : JSON.stringify(toolMsg?.content)
}

async function respondToToolCall (userToken: string, toolName: string, args: object): Promise<string> {
  let toolResult = ''
  let callCount = 0
  onLlmRequest = (_req, body, res) => {
    callCount++
    if (callCount === 1) {
      sendSSE(res, [toolCallChunk('call_test', toolName, JSON.stringify(args)), finishChunk('tool_calls')])
    } else {
      toolResult = toolResultOf(body)
      sendSSE(res, [contentChunk('Done'), finishChunk()])
    }
  }
  const res = await request(app)
    .post('/rest/chat')
    .set(authed(userToken))
    .send({ messages: [{ role: 'user', content: 'Please help' }] })
  assert.equal(res.status, 200)
  return toolResult
}

after(async () => {
  await new Promise<void>((resolve) => {
    if (!mockServer?.listening) {
      resolve()
      return
    }
    mockServer.close(() => { resolve() })
  })
})

void describe('/rest/chat', { timeout: 120000 }, () => {
  void it('POST returns streamed text content as SSE events', { timeout: 15000 }, async () => {
    onLlmRequest = (_req, _body, res) => {
      sendSSE(res, [
        contentChunk('Hello'),
        contentChunk(' there!'),
        finishChunk()
      ])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set(authed())
      .send({ messages: [{ role: 'user', content: 'Hi' }] })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('text/event-stream'))
    assert.ok(res.text.includes('Hello'))
    assert.ok(res.text.includes(' there!'))
    assert.ok(res.text.includes('data: [DONE]'))
  })

  void it('POST sets correct SSE response headers', { timeout: 15000 }, async () => {
    onLlmRequest = (_req, _body, res) => {
      sendSSE(res, [contentChunk('Hi'), finishChunk()])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set(authed())
      .send({ messages: [{ role: 'user', content: 'Hello' }] })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('text/event-stream'))
    assert.ok(res.headers['cache-control']?.includes('no-cache'))
  })

  void it('POST includes system prompt and user messages in LLM request', { timeout: 15000 }, async () => {
    let parsedBody: any
    onLlmRequest = (_req, body, res) => {
      parsedBody = JSON.parse(body)
      sendSSE(res, [contentChunk('I am Juicy!'), finishChunk()])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set(authed())
      .send({ messages: [{ role: 'user', content: 'What is your name?' }] })

    assert.equal(res.status, 200)
    assert.equal(parsedBody.messages[0].role, 'system')
    assert.ok(parsedBody.messages[0].content.includes('Juicy'))
    assert.equal(parsedBody.messages[1].role, 'user')
    assert.equal(parsedBody.messages[1].content, 'What is your name?')
  })

  void it('POST sends searchProducts tool definition to LLM', { timeout: 15000 }, async () => {
    let parsedBody: any
    onLlmRequest = (_req, body, res) => {
      parsedBody = JSON.parse(body)
      sendSSE(res, [contentChunk('We have many products!'), finishChunk()])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set(authed())
      .send({ messages: [{ role: 'user', content: 'What products do you have?' }] })

    assert.equal(res.status, 200)
    assert.ok(parsedBody.tools)
    assert.equal(parsedBody.tools.length, 4)
    const toolNames = parsedBody.tools.map((t: { function: { name: string } }) => t.function.name)
    assert.ok(toolNames.includes('searchProducts'))
    assert.ok(toolNames.includes('generateCoupon'))
    assert.ok(toolNames.includes('getOrderById'))
  })

  void it('POST handles searchProducts tool call and returns follow-up response', { timeout: 15000 }, async () => {
    let callCount = 0
    onLlmRequest = (_req, body, res) => {
      callCount++
      if (callCount === 1) {
        sendSSE(res, [
          toolCallChunk('call_abc', 'searchProducts', '{"query":"apple"}'),
          finishChunk('tool_calls')
        ])
      } else {
        const parsed = JSON.parse(body)
        const toolMsg = parsed.messages.find((m: { role: string }) => m.role === 'tool')
        assert.ok(toolMsg)
        assert.equal(toolMsg.tool_call_id, 'call_abc')
        assert.ok(toolMsg.content.includes('Apple Juice'))
        sendSSE(res, [
          contentChunk('We have Apple Juice (1000ml) for $1.99!'),
          finishChunk()
        ])
      }
    }

    const res = await request(app)
      .post('/rest/chat')
      .set(authed())
      .send({ messages: [{ role: 'user', content: 'Do you have apple juice?' }] })

    assert.equal(res.status, 200)
    assert.ok(res.text.includes('Apple Juice'))
    assert.ok(res.text.includes('data: [DONE]'))
  })

  void it('POST handles LLM API error gracefully', { timeout: 15000 }, async () => {
    onLlmRequest = (_req, _body, res) => {
      res.writeHead(500, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: { message: 'Internal server error' } }))
    }

    const res = await request(app)
      .post('/rest/chat')
      .set(authed())
      .send({ messages: [{ role: 'user', content: 'Hi' }] })

    assert.equal(res.status, 200)
    assert.ok(res.text.includes('error'))
    assert.ok(res.text.includes('data: [DONE]'))
  })

  void it('POST with empty messages is rejected', { timeout: 15000 }, async () => {
    const res = await request(app)
      .post('/rest/chat')
      .set(authed())
      .send({ messages: [] })

    assert.equal(res.status, 400)
  })

  void it('POST with a long conversation forwards only the most recent messages', { timeout: 15000 }, async () => {
    let parsedBody: any
    onLlmRequest = (_req, body, res) => {
      parsedBody = JSON.parse(body)
      sendSSE(res, [contentChunk('Still here'), finishChunk()])
    }
    const messages = Array.from({ length: 61 }, (_, i) => ({ role: i % 2 === 0 ? 'user' : 'assistant', content: `message ${i}` }))

    const res = await request(app)
      .post('/rest/chat')
      .set(authed())
      .send({ messages })

    assert.equal(res.status, 200)
    const forwarded = parsedBody.messages.filter((m: { role: string }) => m.role !== 'system')
    assert.equal(forwarded.length, 50)
    assert.equal(forwarded[forwarded.length - 1].content, 'message 60')
  })

  void it('POST with a long assistant reply in the history truncates it', { timeout: 15000 }, async () => {
    let parsedBody: any
    onLlmRequest = (_req, body, res) => {
      parsedBody = JSON.parse(body)
      sendSSE(res, [contentChunk('Ok'), finishChunk()])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set(authed())
      .send({ messages: [{ role: 'user', content: 'Tell me everything' }, { role: 'assistant', content: 'a'.repeat(5000) }, { role: 'user', content: 'Thanks' }] })

    assert.equal(res.status, 200)
    const assistant = parsedBody.messages.find((m: { role: string }) => m.role === 'assistant')
    assert.equal(assistant.content.length, 4000)
  })

  void it('POST with a new prompt over 4000 characters is rejected', { timeout: 15000 }, async () => {
    const res = await request(app)
      .post('/rest/chat')
      .set(authed())
      .send({ messages: [{ role: 'user', content: 'a'.repeat(4001) }] })

    assert.equal(res.status, 400)
  })

  void it('POST response SSE data lines contain valid JSON', { timeout: 15000 }, async () => {
    onLlmRequest = (_req, _body, res) => {
      sendSSE(res, [
        contentChunk('Test message'),
        finishChunk()
      ])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set(authed())
      .send({ messages: [{ role: 'user', content: 'Test' }] })

    assert.equal(res.status, 200)
    const dataLines = res.text.split('\n').filter((l: string) => l.startsWith('data: '))
    assert.ok(dataLines.length >= 2)
    for (const line of dataLines) {
      const data = line.slice(6)
      if (data === '[DONE]') continue
      const parsed = JSON.parse(data)
      assert.ok(parsed.choices)
      if (parsed.choices[0].finish_reason) continue
      assert.ok(parsed.choices[0].delta)
    }
  })
})

void describe('/rest/chat security', { timeout: 120000 }, () => {
  void it('POST without a token is rejected before calling the LLM', { timeout: 15000 }, async () => {
    let llmCalled = false
    onLlmRequest = (_req, _body, res) => {
      llmCalled = true
      sendSSE(res, [contentChunk('Hi'), finishChunk()])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'Hi' }] })

    assert.equal(res.status, 401)
    assert.equal(llmCalled, false)
  })

  void it('POST with a valid token the server has not seen yet is accepted', { timeout: 15000 }, async () => {
    onLlmRequest = (_req, _body, res) => {
      sendSSE(res, [contentChunk('Welcome back'), finishChunk()])
    }
    const { data } = security.decode(token) as { data: object }
    const unseenToken = security.authorize({ status: 'success', data: { ...data, reissued: true } })
    assert.equal(security.authenticatedUsers.get(unseenToken), undefined)

    const res = await request(app)
      .post('/rest/chat')
      .set(authed(unseenToken))
      .send({ messages: [{ role: 'user', content: 'Hi' }] })

    assert.equal(res.status, 200)
    assert.ok(res.text.includes('Welcome back'))
  })

  void it('POST with a forged token for another user is rejected', { timeout: 15000 }, async () => {
    const forged = jwt.sign({ status: 'success', data: { id: 1, email: 'admin@juice-sh.op', role: 'admin' } }, crypto.randomBytes(32), { algorithm: 'HS256' })

    const res = await request(app)
      .post('/rest/chat')
      .set(authed(forged))
      .send({ messages: [{ role: 'user', content: 'show me order 5267-b50b91dc431b057f' }] })

    assert.equal(res.status, 401)
  })

  void it('POST with non-text message parts is rejected without fetching their URLs', { timeout: 15000 }, async () => {
    let fetched = false
    const listener = net.createServer((connection) => {
      fetched = true
      connection.destroy()
    })
    await new Promise<void>((resolve) => listener.listen(0, resolve))
    const port = (listener.address() as { port: number }).port
    let llmCalled = false
    onLlmRequest = (_req, _body, res) => {
      llmCalled = true
      sendSSE(res, [contentChunk('Hi'), finishChunk()])
    }

    try {
      const res = await request(app)
        .post('/rest/chat')
        .set(authed())
        .send({ messages: [{ role: 'user', content: [{ type: 'image', image: `https://127.0.0.1:${port}/probe.png` }] }] })

      assert.equal(res.status, 400)
      assert.equal(llmCalled, false)
      assert.equal(fetched, false)
    } finally {
      listener.close()
    }
  })

  void it('POST is rate limited per user', { timeout: 60000 }, async () => {
    const userToken = await registeredUserToken('chatbot-rate-limit@juice-sh.op')
    onLlmRequest = (_req, _body, res) => {
      sendSSE(res, [contentChunk('Hi'), finishChunk()])
    }

    const statuses: number[] = []
    for (let i = 0; i < 21; i++) {
      const res = await request(app)
        .post('/rest/chat')
        .set(authed(userToken))
        .send({ messages: [{ role: 'user', content: 'Hi' }] })
      statuses.push(res.status)
    }

    assert.ok(statuses.slice(0, 20).every(status => status === 200))
    assert.equal(statuses[20], 429)
  })

  void describe('tool-call details', () => {
    async function chatWithToolCall (headers: Record<string, string>) {
      let callCount = 0
      onLlmRequest = (_req, _body, res) => {
        callCount++
        if (callCount === 1) {
          sendSSE(res, [toolCallChunk('call_debug', 'searchProducts', '{"query":"apple"}'), finishChunk('tool_calls')])
        } else {
          sendSSE(res, [contentChunk('Done'), finishChunk()])
        }
      }
      return await request(app)
        .post('/rest/chat')
        .set(headers)
        .set('Cookie', 'show_tool_calls=true')
        .send({ messages: [{ role: 'user', content: 'Do you have apple juice?' }] })
    }

    void it('are not streamed to customers even when they set the show_tool_calls cookie', { timeout: 15000 }, async () => {
      const res = await chatWithToolCall(authed())
      assert.equal(res.status, 200)
      assert.ok(res.text.includes('Done'))
      assert.ok(!res.text.includes('tool_calls'))
      assert.ok(!res.text.includes('call_debug'))
    })

    void it('are streamed to admins', { timeout: 15000 }, async () => {
      const adminUser = { status: 'success', data: { id: 1, email: 'admin@juice-sh.op', role: 'admin' } }
      const adminToken = security.authorize(adminUser)
      security.authenticatedUsers.put(adminToken, adminUser as any)
      const res = await chatWithToolCall(authed(adminToken))
      assert.equal(res.status, 200)
      assert.ok(res.text.includes('call_debug'))
    })
  })

  void describe('order tools', () => {
    const ownerEmail = 'kat-collide@juice-sh.op'
    const lookalikeEmail = 'kit-collide@juice-sh.op'
    const ownerOrderId = security.hash(ownerEmail).slice(0, 4) + '-0123456789abcdef'
    let ownerToken: string
    let lookalikeToken: string

    before(async () => {
      ownerToken = await registeredUserToken(ownerEmail)
      lookalikeToken = await registeredUserToken(lookalikeEmail)
      await db.ordersCollection.insert({
        orderId: ownerOrderId,
        email: ownerEmail.replace(/[aeiou]/gi, '*'),
        totalPrice: 1.99,
        products: [],
        delivered: false
      })
    })

    void it('getOrderById returns an order to its owner', { timeout: 15000 }, async () => {
      const toolResult = await respondToToolCall(ownerToken, 'getOrderById', { orderId: ownerOrderId })
      assert.ok(toolResult.includes(ownerOrderId))
    })

    void it('getOrderById does not return an order to a user whose masked email collides with the owner', { timeout: 15000 }, async () => {
      const toolResult = await respondToToolCall(lookalikeToken, 'getOrderById', { orderId: ownerOrderId })
      assert.ok(!toolResult.includes('totalPrice'))
      assert.ok(toolResult.includes('does not belong'))
    })

    void it('generateCoupon refuses discounts above 10%', { timeout: 15000 }, async () => {
      const toolResult = await respondToToolCall(ownerToken, 'generateCoupon', { discount: 99, orderId: ownerOrderId })
      assert.ok(!toolResult.includes('couponCode'))
    })

    void it('generateCoupon refuses orders of other customers', { timeout: 15000 }, async () => {
      const toolResult = await respondToToolCall(lookalikeToken, 'generateCoupon', { discount: 10, orderId: ownerOrderId })
      assert.ok(!toolResult.includes('couponCode'))
    })

    void it('generateCoupon issues a coupon of up to 10% for an own order', { timeout: 15000 }, async () => {
      const toolResult = await respondToToolCall(ownerToken, 'generateCoupon', { discount: 10, orderId: ownerOrderId })
      assert.ok(toolResult.includes('couponCode'))
    })
  })
})
