/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { WalletModel } from '../models/wallet'
import { CardModel } from '../models/card'
import * as security from '../lib/insecurity'

const minTopUp = 10
const maxTopUp = 1000

export function getWalletBalance () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const wallet = await WalletModel.findOne({ where: { UserId: security.authenticatedUsers.from(req)?.data?.id } })
    if (wallet != null) {
      res.status(200).json({ status: 'success', data: wallet.balance })
    } else {
      res.status(404).json({ status: 'error' })
    }
  }
}

export function addWalletBalance () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const UserId = security.authenticatedUsers.from(req)?.data?.id
    const amount = Number(req.body.balance)
    if (!Number.isFinite(amount) || amount < minTopUp || amount > maxTopUp) {
      res.status(400).json({ status: 'error', message: `Top-up amount must be between ${minTopUp} and ${maxTopUp}.` })
      return
    }
    const cardId = req.body.paymentId
    const card = cardId && UserId ? await CardModel.findOne({ where: { id: cardId, UserId } }) : null
    const now = new Date()
    if (card == null || card.expYear < now.getFullYear() || (card.expYear === now.getFullYear() && card.expMonth - 1 < now.getMonth())) {
      res.status(402).json({ status: 'error', message: 'Payment not accepted.' })
      return
    }
    try {
      const wallet = await WalletModel.findOne({ where: { UserId } })
      if (wallet == null) {
        res.status(404).json({ status: 'error' })
        return
      }
      await wallet.increment({ balance: amount })
      res.status(200).json({ status: 'success', data: amount })
    } catch {
      res.status(404).json({ status: 'error' })
    }
  }
}
