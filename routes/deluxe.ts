/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import { WalletModel } from '../models/wallet'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import { CardModel } from '../models/card'
import * as models from '../models/index'
import * as utils from '../lib/utils'

const deluxePrice = 49

class PaymentError extends Error {}

export function upgradeToDeluxe () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const UserId = security.authenticatedUsers.from(req)?.data?.id
      const user = UserId ? await UserModel.findOne({ where: { id: UserId, role: security.roles.customer } }) : null
      if (user == null) {
        res.status(400).json({ status: 'error', error: 'Something went wrong. Please try again!' })
        return
      }
      const paymentMode = req.body.paymentMode
      if (paymentMode !== 'wallet' && paymentMode !== 'card') {
        res.status(400).json({ status: 'error', error: 'Please select a payment method.' })
        return
      }

      if (paymentMode === 'card') {
        const card = await CardModel.findOne({ where: { id: req.body.paymentId, UserId } })
        if ((card == null) || card.expYear < new Date().getFullYear() || (card.expYear === new Date().getFullYear() && card.expMonth - 1 < new Date().getMonth())) {
          res.status(400).json({ status: 'error', error: 'Invalid Card' })
          return
        }
      }

      let updatedUser: UserModel
      try {
        updatedUser = await models.sequelize.transaction(async (transaction) => {
          if (paymentMode === 'wallet') {
            const wallet = await WalletModel.findOne({ where: { UserId }, transaction })
            if (wallet == null || wallet.balance < deluxePrice) {
              throw new PaymentError('Insuffienct funds in Wallet')
            }
            const [debited] = await WalletModel.update({ balance: wallet.balance - deluxePrice }, { where: { id: wallet.id, balance: wallet.balance }, transaction, validate: false })
            if (debited !== 1) {
              throw new PaymentError('Insuffienct funds in Wallet')
            }
          }
          const [upgraded] = await UserModel.update({ role: security.roles.deluxe, deluxeToken: security.deluxeToken(user.email) }, { where: { id: UserId, role: security.roles.customer }, transaction })
          if (upgraded !== 1) {
            throw new PaymentError('Something went wrong. Please try again!')
          }
          const deluxeUser = await UserModel.findByPk(UserId, { transaction })
          if (deluxeUser == null) {
            throw new PaymentError('Something went wrong. Please try again!')
          }
          return deluxeUser
        })
      } catch (error) {
        res.status(400).json({ status: 'error', error: error instanceof PaymentError ? error.message : 'Something went wrong. Please try again!' })
        return
      }

      const userWithStatus = utils.queryResultToJson(updatedUser)
      const updatedToken = security.authorize(userWithStatus)
      security.authenticatedUsers.put(updatedToken, userWithStatus)
      res.status(200).json({ status: 'success', data: { confirmation: 'Congratulations! You are now a deluxe member!', token: updatedToken } })
    } catch (err: unknown) {
      res.status(400).json({ status: 'error', error: 'Something went wrong: ' + utils.getErrorMessage(err) })
    }
  }
}

export function deluxeMembershipStatus () {
  return (req: Request, res: Response, next: NextFunction) => {
    if (security.isCustomer(req)) {
      res.status(200).json({ status: 'success', data: { membershipCost: 49 } })
    } else if (security.isDeluxe(req)) {
      res.status(400).json({ status: 'error', error: 'You are already a deluxe member!' })
    } else {
      res.status(400).json({ status: 'error', error: 'You are not eligible for deluxe membership!' })
    }
  }
}
