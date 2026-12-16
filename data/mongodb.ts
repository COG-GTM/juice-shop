/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

// @ts-expect-error FIXME due to non-existing type definitions for MarsDB
import * as MarsDB from 'marsdb'

export const reviewsCollection = new MarsDB.Collection('posts')
export const ordersCollection = new MarsDB.Collection('orders')

export async function findOrdersOfUser (userId?: number) {
  if (!userId) return []
  return await ordersCollection.find({ UserId: userId })
}

export async function findOrderOfUser (orderId: string, userId?: number) {
  if (!userId) return null
  return await ordersCollection.findOne({ orderId, UserId: userId })
}
