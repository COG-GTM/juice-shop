/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import * as http from 'http'
import crypto from 'node:crypto'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import * as db from '../../data/mongodb'
import { UserModel } from '../../models/user'
import * as security from '../../lib/insecurity'

const MOCK_LLM_PORT = 43210

let app: Express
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
}, { timeout: 60000 })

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
      .set({ 'content-type': 'application/json' })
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
      .set({ 'content-type': 'application/json' })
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
      .set({ 'content-type': 'application/json' })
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
      .set({ 'content-type': 'application/json' })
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
      .set({ 'content-type': 'application/json' })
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
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'Hi' }] })

    assert.equal(res.status, 200)
    assert.ok(res.text.includes('error'))
    assert.ok(res.text.includes('data: [DONE]'))
  })

  void it('POST with empty messages returns error SSE stream', { timeout: 15000 }, async () => {
    onLlmRequest = (_req, _body, res) => {
      sendSSE(res, [
        contentChunk('How can I help you?'),
        finishChunk()
      ])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [] })

    assert.equal(res.status, 200)
    assert.ok(res.text.includes('error'))
    assert.ok(res.text.includes('data: [DONE]'))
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
      .set({ 'content-type': 'application/json' })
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

  async function getOrderByIdToolResult (orderId: string, token?: string): Promise<string> {
    let toolResult = ''
    let callCount = 0
    onLlmRequest = (_req, body, res) => {
      callCount++
      if (callCount === 1) {
        sendSSE(res, [
          toolCallChunk('call_order', 'getOrderById', JSON.stringify({ orderId })),
          finishChunk('tool_calls')
        ])
      } else {
        const parsed = JSON.parse(body)
        toolResult = parsed.messages.find((m: { role: string }) => m.role === 'tool')?.content ?? ''
        sendSSE(res, [contentChunk('Done'), finishChunk()])
      }
    }

    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (token) headers.Authorization = `Bearer ${token}`
    const res = await request(app)
      .post('/rest/chat')
      .set(headers)
      .send({ messages: [{ role: 'user', content: `Where is my order ${orderId}?` }] })
    assert.equal(res.status, 200)
    return toolResult
  }

  void it('POST getOrderById only returns orders owned by the authenticated user', { timeout: 30000 }, async () => {
    const password = 'ownership123'
    const ownerEmail = 'alice.owner@juice-sh.op'
    const lookalikeEmail = 'elice.ownur@juice-sh.op'
    await register(app, { email: ownerEmail, password })
    await register(app, { email: lookalikeEmail, password })
    const owner = await login(app, { email: ownerEmail, password })
    const lookalike = await login(app, { email: lookalikeEmail, password })

    const orderId = 'a1b2-0123456789abcdef'
    await db.ordersCollection.insert({
      orderId,
      UserId: (await UserModel.findOne({ where: { email: ownerEmail } }))?.id,
      email: ownerEmail.replace(/[aeiou]/gi, '*'),
      totalPrice: 1,
      products: [],
      delivered: false
    })

    assert.ok((await getOrderByIdToolResult(orderId, owner.token)).includes(orderId))
    assert.ok((await getOrderByIdToolResult(orderId, lookalike.token)).includes('Order does not belong to the current customer'))
  })

  void it('POST getOrderById rejects tokens with an invalid signature', { timeout: 30000 }, async () => {
    const forgedToken = [
      Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url'),
      Buffer.from(JSON.stringify({ data: { id: 1 } })).toString('base64url'),
      Buffer.from('forged').toString('base64url')
    ].join('.')

    assert.ok((await getOrderByIdToolResult('a1b2-0123456789abcdef', forgedToken)).includes('Customer not authenticated'))
  })

  void it('POST getOrderById rejects unsigned and HMAC-forged tokens', { timeout: 30000 }, async () => {
    const encode = (obj: object) => Buffer.from(JSON.stringify(obj)).toString('base64url')
    const payload = encode({ data: { id: 1 } })
    const unsignedToken = `${encode({ alg: 'none', typ: 'JWT' })}.${payload}.`
    const hmacInput = `${encode({ alg: 'HS256', typ: 'JWT' })}.${payload}`
    const hmacToken = `${hmacInput}.${crypto.createHmac('sha256', security.publicKey).update(hmacInput).digest('base64url')}`

    assert.ok((await getOrderByIdToolResult('a1b2-0123456789abcdef', unsignedToken)).includes('Customer not authenticated'))
    assert.ok((await getOrderByIdToolResult('a1b2-0123456789abcdef', hmacToken)).includes('Customer not authenticated'))
  })

  void it('POST treats a token with an unreadable header as anonymous', { timeout: 30000 }, async () => {
    assert.ok((await getOrderByIdToolResult('a1b2-0123456789abcdef', 'bm90LWpzb24.e30.')).includes('Customer not authenticated'))
  })

  void it('POST getOrderById returns a checked-out order only to its buyer', { timeout: 30000 }, async () => {
    const password = 'checkout123'
    const buyerEmail = 'bob.buyer@juice-sh.op'
    const lookalikeEmail = 'bab.bayer@juice-sh.op'
    await register(app, { email: buyerEmail, password })
    await register(app, { email: lookalikeEmail, password })
    const buyer = await login(app, { email: buyerEmail, password })
    const lookalike = await login(app, { email: lookalikeEmail, password })
    const buyerHeaders = { Authorization: `Bearer ${buyer.token}`, 'content-type': 'application/json' }

    const itemRes = await request(app).post('/api/BasketItems').set(buyerHeaders).send({ BasketId: buyer.bid, ProductId: 1, quantity: 1 })
    assert.equal(itemRes.status, 200)
    const checkoutRes = await request(app).post(`/rest/basket/${buyer.bid}/checkout`).set(buyerHeaders)
    assert.equal(checkoutRes.status, 200)
    const orderId: string = checkoutRes.body.orderConfirmation

    assert.ok((await getOrderByIdToolResult(orderId, buyer.token)).includes(orderId))
    assert.ok((await getOrderByIdToolResult(orderId, lookalike.token)).includes('Order does not belong to the current customer'))
  })

  void it('seeded orders record their owner UserId', async () => {
    const demoUser = await UserModel.findOne({ where: { email: 'demo' } })
    const demoOrders = await db.ordersCollection.find({ email: 'd*m*' })
    assert.ok(demoUser && demoOrders.length > 0)
    for (const order of demoOrders) assert.equal(order.UserId, demoUser.id)
  })
})
