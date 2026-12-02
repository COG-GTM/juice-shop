/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type CardModel } from '../models/card'

export const MIN_TOP_UP_AMOUNT = 10
export const MAX_TOP_UP_AMOUNT = 1000

export function isValidTopUpAmount (amount: unknown): amount is number {
  return typeof amount === 'number' && Number.isSafeInteger(amount) && amount >= MIN_TOP_UP_AMOUNT && amount <= MAX_TOP_UP_AMOUNT
}

export interface ChargeConfirmation {
  cardId: number
  amount: number
}

function isExpired (card: CardModel, now: Date): boolean {
  const currentYear = now.getFullYear()
  const currentMonth = now.getMonth() + 1
  return card.expYear < currentYear || (card.expYear === currentYear && card.expMonth < currentMonth)
}

export async function chargeCard (card: CardModel, amount: number, now: Date = new Date()): Promise<ChargeConfirmation | null> {
  if (!isValidTopUpAmount(amount) || isExpired(card, now)) {
    return null
  }
  return { cardId: card.id, amount }
}
