/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'

interface OrderLine {
  productId: number
  quantity: number
  customerReference?: string | string[]
  couponCode?: string
}

export function parseOrderLines (orderLinesData: unknown): OrderLine[] {
  let parsed: unknown = orderLinesData
  if (typeof orderLinesData === 'string') {
    try {
      parsed = JSON.parse(orderLinesData)
    } catch {
      throw new Error('orderLinesData must be valid JSON')
    }
  }
  const lines = Array.isArray(parsed) ? parsed : [parsed]
  if (!lines.every(isOrderLine)) {
    throw new Error('orderLinesData must contain order lines with an integer productId and a positive integer quantity')
  }
  return lines
}

function isOrderLine (line: unknown): line is OrderLine {
  if (line === null || typeof line !== 'object' || Array.isArray(line)) return false
  const { productId, quantity, customerReference, couponCode } = line as Record<string, unknown>
  return Number.isInteger(productId) &&
    Number.isInteger(quantity) && (quantity as number) >= 1 &&
    (customerReference === undefined || typeof customerReference === 'string' ||
      (Array.isArray(customerReference) && customerReference.every((ref) => typeof ref === 'string'))) &&
    (couponCode === undefined || typeof couponCode === 'string')
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (body.orderLinesData !== undefined && body.orderLinesData !== '') {
      try {
        parseOrderLines(body.orderLinesData)
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid orderLinesData' })
        return
      }
    }
    res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
