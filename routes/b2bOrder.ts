/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import { z } from 'zod'

import * as security from '../lib/insecurity'

const orderLineSchema = z.object({
  productId: z.number().int(),
  quantity: z.number().int().min(1),
  customerReference: z.union([z.string().max(100), z.array(z.string().max(100)).max(10)]).optional(),
  couponCode: z.string().max(100).optional()
}).strict()

const orderLinesSchema = z.union([orderLineSchema, z.array(orderLineSchema).min(1).max(100)])

export function b2bOrder () {
  return ({ body }: Request, res: Response) => {
    const orderLinesData = body.orderLinesData
    if (orderLinesData !== undefined && orderLinesData !== '') {
      if (typeof orderLinesData !== 'string' || !isValidOrderLines(orderLinesData)) {
        return res.status(400).json({ error: 'Invalid orderLinesData: expected JSON order line(s) as documented in the API specification.' })
      }
    }
    res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
  }

  function isValidOrderLines (orderLinesData: string) {
    try {
      return orderLinesSchema.safeParse(JSON.parse(orderLinesData)).success
    } catch {
      return false
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
