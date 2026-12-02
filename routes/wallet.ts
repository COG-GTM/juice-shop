/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { WalletModel } from '../models/wallet'
import { CardModel } from '../models/card'

export function getWalletBalance () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const wallet = await WalletModel.findOne({ where: { UserId: req.body.UserId } })
    if (wallet != null) {
      res.status(200).json({ status: 'success', data: wallet.balance })
    } else {
      res.status(404).json({ status: 'error' })
    }
  }
}

const MIN_TOP_UP_AMOUNT = 10
const MAX_TOP_UP_AMOUNT = 1000

function parseTopUpAmount (value: unknown): number | null {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null
  if (value < MIN_TOP_UP_AMOUNT || value > MAX_TOP_UP_AMOUNT) return null
  return value
}

async function chargeCard (card: CardModel, amount: number): Promise<boolean> {
  const now = new Date()
  const expiresAfterThisMonth = card.expYear > now.getFullYear() ||
    (card.expYear === now.getFullYear() && card.expMonth >= now.getMonth() + 1)
  return amount > 0 && expiresAfterThisMonth
}

export function addWalletBalance () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const amount = parseTopUpAmount(req.body.balance)
    if (amount === null) {
      res.status(400).json({ status: 'error', message: `Amount must be a number between ${MIN_TOP_UP_AMOUNT} and ${MAX_TOP_UP_AMOUNT}.` })
      return
    }
    const cardId = req.body.paymentId
    const card = cardId ? await CardModel.findOne({ where: { id: cardId, UserId: req.body.UserId } }) : null
    if (card == null || !(await chargeCard(card, amount))) {
      res.status(402).json({ status: 'error', message: 'Payment not accepted.' })
      return
    }
    try {
      await WalletModel.increment({ balance: amount }, { where: { UserId: req.body.UserId } })
      res.status(200).json({ status: 'success', data: amount })
    } catch {
      res.status(404).json({ status: 'error' })
    }
  }
}
