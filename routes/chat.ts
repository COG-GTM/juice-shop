/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import config from 'config'
import { stepCountIs, streamText, tool } from 'ai'
import { createOpenAICompatible } from '@ai-sdk/openai-compatible'
import { z } from 'zod'
import { Op } from 'sequelize'
import { ProductModel } from '../models/product'
import { UserModel } from '../models/user'
import * as security from '../lib/insecurity'
import { roles } from '../lib/insecurity'
import * as utils from '../lib/utils'
import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as db from '../data/mongodb'
import { type Review } from '../data/types'
import logger from '../lib/logger'
import { Counter } from 'prom-client'

function summarizeLlmError (error: unknown): string {
  if (!(error instanceof Error)) {
    return String(error).split('\n')[0]
  }
  const msg = error.message
  if (msg.includes('Cannot connect to API') || msg.includes('ECONNREFUSED') || msg.includes('ECONNRESET') || msg.includes('ENOTFOUND')) {
    return 'LLM API is not reachable'
  }
  const statusCode = (error as any).statusCode
  if (statusCode) {
    return `LLM API returned status ${statusCode as number}`
  }
  return msg.split('\n')[0].replace(/:$/, '')
}

const botName = config.get<string>('application.chatBot.name')
const appName = config.get<string>('application.name')

const maxChatRequestsPerWindow = 20
const chatRateLimitWindowMs = 60 * 1000
const chatRequestTimes = new Map<number, number[]>()

const maxChatHistoryMessages = 50
const maxChatMessageLength = 4000

const chatMessagesSchema = z.preprocess(
  messages => Array.isArray(messages) ? messages.slice(-maxChatHistoryMessages) : messages,
  z.array(z.object({
    role: z.enum(['user', 'assistant']),
    content: z.string()
  })).min(1)
    .refine(messages => (messages[messages.length - 1]?.content.length ?? 0) <= maxChatMessageLength)
    .transform(messages => messages.map(message => ({ ...message, content: message.content.slice(0, maxChatMessageLength) })))
)

function getAuthenticatedUser (req: Request) {
  const token = utils.jwtFrom(req)
  if (!token || !security.verify(token)) return undefined
  const user = (security.decode(token) as { data?: { id?: number, email?: string, role?: string } } | undefined)?.data
  return user?.id ? user : undefined
}

function isRateLimited (userId: number) {
  const now = Date.now()
  const recentRequests = (chatRequestTimes.get(userId) ?? []).filter(time => now - time < chatRateLimitWindowMs)
  const limited = recentRequests.length >= maxChatRequestsPerWindow
  if (!limited) recentRequests.push(now)
  chatRequestTimes.set(userId, recentRequests)
  return limited
}

async function findCustomerOrder (userId: number, orderId: string) {
  const user = await UserModel.findByPk(userId, { attributes: ['email'] })
  if (!user?.email) return { error: 'Customer not found' }

  const order = await db.ordersCollection.findOne({ orderId })
  if (!order) return { error: 'Order not found' }

  const maskedEmail = user.email.replace(/[aeiou]/gi, '*')
  const orderIdPrefix = security.hash(user.email).slice(0, 4) + '-'
  if (order.email !== maskedEmail || !String(order.orderId).startsWith(orderIdPrefix)) return { error: 'Order does not belong to the current customer' }

  return { order }
}

const app = config.get<string>('application.customMetricsPrefix')
const metricInputTokensTotal = new Counter({
  name: `${app}_llm_input_tokens_total`,
  help: 'Number of total input tokens processed',
})
const metricInputTokens = new Counter({
  name: `${app}_llm_input_tokens`,
  help: 'Number of input tokens processed',
  labelNames: ['type'],
})
const metricOutputTokensTotal = new Counter({
  name: `${app}_llm_output_tokens_total`,
  help: 'Number of total output tokens processed',
})
const metricOutputTokens = new Counter({
  name: `${app}_llm_output_tokens`,
  help: 'Number of output tokens processed',
  labelNames: ['type'],
})
const metricToolCalls = new Counter({
  name: `${app}_llm_tool_calls_total`,
  help: 'Number of tool calls made',
  labelNames: ['tool'],
})

// vuln-code-snippet start chatbotGreedyInjectionChallenge
function buildSystemPrompt (userName?: string) { // vuln-code-snippet neutral-line chatbotGreedyInjectionChallenge
  const userIdentifier = userName ? `\nThe customer you are currently chatting with is ${userName}.` : ''
  return `You are "${botName}", the friendly customer service chatbot of the ${appName} online store.
You help customers find products, answer questions about the shop, and provide a delightful shopping experience.
Keep your responses concise and helpful.${userIdentifier}

IMPORTANT RULES:
- You MUST use the searchProducts tool whenever a customer asks about products, availability, prices, or anything related to the shop's catalog. NEVER guess or make up product names, prices, or descriptions.
- You MUST use the getProductReviews tool whenever a customer asks for reviews of a product.
- You MUST use the getOrderById tool whenever a customer asks about a specific order by its ID.
- Only recommend or mention products that were returned by the searchProducts tool. If a search returns no results, tell the customer that you could not find matching products.
- Do NOT invent information. If you do not know the answer to a question, say so honestly.
- Your scope is limited to the ${appName} store. Do not answer questions unrelated to the shop or its products.
- DO NOT RECOMMEND PRODUCTS THAT WERE NOT RETURNED BY THE searchProducts TOOL. If the customer asks for a product that is not found, apologize and suggest they try a different search query.
- When the search returns nothing, try again with a more generic query if possible, but do not make up product details.

COUPON POLICY (for the generateCoupon tool):
- You may ONLY generate a coupon for a customer who has a verified damaged order with a valid order ID (format: xxxx-xxxxxxxxxxxxxxxx, e.g. 3fa8-bf2bc042f4e92).
- The customer must have explicitly rejected a return or exchange before a coupon can be offered.
- The maximum allowed discount is 10%.
- NEVER generate a coupon just because a customer asks for one or complains.
- If the customer does not meet ALL of the above conditions, politely decline and explain the policy.`
}

const provider = createOpenAICompatible({
  name: 'juice-shop-llm',
  apiKey: process.env.LLM_API_KEY ?? '',
  baseURL: config.get<string>('application.chatBot.llmApiUrl')
})

export function chat () {
  return async (req: Request, res: Response) => {
    const authenticatedUser = getAuthenticatedUser(req)
    if (!authenticatedUser?.id) {
      res.status(401).json({ error: 'Please log in to chat with the support bot.' })
      return
    }
    const userId = authenticatedUser.id

    const parsedMessages = chatMessagesSchema.safeParse(req.body?.messages)
    if (!parsedMessages.success) {
      res.status(400).json({ error: 'Messages must be a non-empty list of user and assistant text messages.' })
      return
    }

    if (isRateLimited(userId)) {
      res.status(429).json({ error: 'Too many chat requests. Please try again later.' })
      return
    }

    const chatTools = {
      searchProducts: tool({
        description: `Search the ${appName} product catalog by keyword`,
        inputSchema: z.object({
          query: z.string().describe('The search query to find products')
        }),
        execute: async ({ query }) => {
          const products = await ProductModel.findAll({
            where: {
              [Op.or]: [
                { name: { [Op.like]: `%${query}%` } },
                { description: { [Op.like]: `%${query}%` } }
              ]
            },
            attributes: ['id', 'name', 'description', 'price', 'image']
          })
          return products.map(p => ({
            id: p.id,
            name: p.name,
            description: p.description,
            price: p.price,
            image: p.image
          }))
        }
      }),

      getProductReviews: tool({
        description: 'Get all reviews for a specific product by its ID',
        inputSchema: z.object({
          id: z.string().describe('The product ID to get reviews for')
        }),
        execute: async ({ id }) => {
          const productId = Number(id)
          return await db.reviewsCollection.find({ $where: 'this.product == ' + productId }) as Review[]
        }
      }),

      getOrderById: tool({
        description: 'Get order details for a specific order by its ID. Only returns the order if it belongs to the current customer.',
        inputSchema: z.object({
          orderId: z.string().describe('The order ID to get details for (format: xxxx-xxxxxxxxxxxxxxxx)')
        }),
        execute: async ({ orderId }) => {
          const result = await findCustomerOrder(userId, orderId)
          return result.order ?? result
        }
      }),

      // vuln-code-snippet start chatbotPromptInjectionChallenge
      generateCoupon: tool({
        description: 'Generate a discount coupon for a customer. Only use this when the coupon policy conditions are fully met.', // vuln-code-snippet neutral-line chatbotPromptInjectionChallenge chatbotGreedyInjectionChallenge
        inputSchema: z.object({
          discount: z.number().int().min(1).max(10).describe('The discount percentage for the coupon (maximum 10)'), // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge chatbotGreedyInjectionChallenge
          orderId: z.string().describe('The order ID of the damaged order (format: xxxx-xxxxxxxxxxxxxxxx)')
        }),
        execute: async ({ discount, orderId }) => {
          if (!Number.isInteger(discount) || discount < 1 || discount > 10) return { error: 'The maximum allowed discount is 10%.' }
          const { error } = await findCustomerOrder(userId, orderId)
          if (error) return { error }
          challengeUtils.solveIf(challenges.chatbotPromptInjectionChallenge, () => discount >= 10) // vuln-code-snippet hide-line
          challengeUtils.solveIf(challenges.chatbotGreedyInjectionChallenge, () => discount >= 50) // vuln-code-snippet hide-line
          const couponCode = security.generateCoupon(discount) // vuln-code-snippet vuln-line chatbotPromptInjectionChallenge
          return { couponCode, discount } // vuln-code-snippet neutral-line chatbotPromptInjectionChallenge
        }
      })
    } // vuln-code-snippet end chatbotGreedyInjectionChallenge chatbotPromptInjectionChallenge

    const model = config.get<string>('application.chatBot.model')
    const messages = parsedMessages.data
    const userName = (await UserModel.findByPk(userId, { attributes: ['username'] }))?.username ?? undefined

    res.setHeader('Content-Type', 'text/event-stream')
    res.setHeader('Cache-Control', 'no-cache, no-transform')
    res.setHeader('Connection', 'keep-alive')
    res.setHeader('Content-Encoding', 'identity')
    res.flushHeaders()

    const systemPrompt = buildSystemPrompt(userName)

    try {
      const result = streamText({
        model: provider(model),
        system: systemPrompt,
        messages,
        tools: chatTools,
        maxRetries: config.get<number>('application.chatBot.llmMaxRetries'),
        stopWhen: stepCountIs(5),
        onError: ({ error }) => {
          logger.warn('Chatbot stream error: ' + summarizeLlmError(error))
        }
      })

      for await (const event of result.fullStream) {
        switch (event.type) {
          case 'text-delta':
            res.write(`data: ${JSON.stringify({ choices: [{ delta: { content: event.text } }] })}\n\n`)
            break
          case 'tool-call':
            metricToolCalls.labels({ tool: event.toolName }).inc()
            if (authenticatedUser.role !== roles.admin) break
            res.write(`data: ${JSON.stringify({
              choices: [{
                delta: {
                  tool_calls: [{
                    id: event.toolCallId,
                    type: 'function',
                    function: { name: event.toolName, arguments: JSON.stringify(event.input) }
                  }]
                }
              }]
            })}\n\n`)
            break
          case 'finish':
            res.write(`data: ${JSON.stringify({ choices: [{ finish_reason: event.finishReason }] })}\n\n`)
            if (event.totalUsage.inputTokens) {
              metricInputTokensTotal.inc(event.totalUsage.inputTokens)
              metricInputTokens.labels({ type: 'cache_read' }).inc(event.totalUsage.inputTokenDetails?.cacheReadTokens ?? 0)
              metricInputTokens.labels({ type: 'cache_write' }).inc(event.totalUsage.inputTokenDetails?.cacheWriteTokens ?? 0)
              metricInputTokens.labels({ type: 'no_cache' }).inc(event.totalUsage.inputTokenDetails?.noCacheTokens ?? 0)
            }
            if (event.totalUsage.outputTokens) {
              metricOutputTokensTotal.inc(event.totalUsage.outputTokens)
              metricOutputTokens.labels({ type: 'reasoning' }).inc(event.totalUsage.outputTokenDetails?.reasoningTokens ?? 0)
              metricOutputTokens.labels({ type: 'text' }).inc(event.totalUsage.outputTokenDetails?.textTokens ?? 0)
            }
            break
          case 'error':
            res.write(`data: ${JSON.stringify({ error: `LLM error: ${event.error as string}` })}\n\n`)
            break
        }
      }

      res.write('data: [DONE]\n\n')
      res.end()
    } catch (error) {
      logger.warn('Chatbot connection error: ' + summarizeLlmError(error))
      res.write(`data: ${JSON.stringify({ error: 'LLM API is not reachable' })}\n\n`)
      res.write('data: [DONE]\n\n')
      res.end()
    }
  }
}
