/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import path from 'node:path'
import config from 'config'
import { type Request, type Response, type NextFunction } from 'express'

import { challenges, products } from '../data/datacache'
import * as challengeUtils from '../lib/challengeUtils'
import { BasketItemModel } from '../models/basketitem'
import { DeliveryModel } from '../models/delivery'
import { QuantityModel } from '../models/quantity'
import { ProductModel } from '../models/product'
import { BasketModel } from '../models/basket'
import { WalletModel } from '../models/wallet'
import { CardModel } from '../models/card'
import * as models from '../models/index'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'
import * as db from '../data/mongodb'

interface Product {
  quantity: number
  id?: number
  name: string
  price: number
  total: number
  bonus: number
}

const orderConfirmationsDir = path.join('data', 'orders')
const dayInMs = 24 * 60 * 60 * 1000

class CheckoutError extends Error {
  constructor (readonly status: number, message: string) {
    super(message)
  }
}

export function placeOrder () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const id = req.params.id
      const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
      if (basket == null) {
        next(new Error(`Basket with id=${id} does not exist.`))
        return
      }
      const customer = security.authenticatedUsers.from(req)
      const UserId = customer?.data?.id
      const email = customer?.data?.email ?? ''
      if (!UserId || basket.UserId !== UserId) {
        res.status(403).json({ status: 'error', error: { message: 'Invalid BasketId' } })
        return
      }

      const basketItems = (basket.Products ?? []).filter((product): product is ProductModel & { BasketItem: BasketItemModel } => product.BasketItem != null)
      if (basketItems.length === 0) {
        res.status(400).json({ status: 'error', error: { message: 'Your basket is empty.' } })
        return
      }
      if (basketItems.some(({ BasketItem }) => !Number.isInteger(BasketItem.quantity) || BasketItem.quantity < 1)) {
        res.status(400).json({ status: 'error', error: { message: 'Quantity must be a positive whole number.' } })
        return
      }

      const paymentId = req.body.orderDetails?.paymentId
      if (paymentId !== 'wallet') {
        const card = paymentId ? await CardModel.findOne({ where: { id: paymentId, UserId } }) : null
        const now = new Date()
        if (card == null || card.expYear < now.getFullYear() || (card.expYear === now.getFullYear() && card.expMonth - 1 < now.getMonth())) {
          res.status(402).json({ status: 'error', error: { message: 'Payment not accepted.' } })
          return
        }
      }

      const isDeluxe = security.isDeluxe(req)
      let totalPrice = 0
      let totalPoints = 0
      const basketProducts: Product[] = []
      for (const { BasketItem, price, deluxePrice, name, id } of basketItems) {
        challengeUtils.solveIf(challenges.christmasSpecialChallenge, () => { return BasketItem.ProductId === products.christmasSpecial.id })
        const itemPrice = isDeluxe ? deluxePrice : price
        const itemTotal = itemPrice * BasketItem.quantity
        const itemBonus = Math.round(itemPrice / 10) * BasketItem.quantity
        basketProducts.push({ quantity: BasketItem.quantity, id, name: req.__(name), price: itemPrice, total: itemTotal, bonus: itemBonus })
        totalPrice += itemTotal
        totalPoints += itemBonus
      }
      const discount = calculateApplicableDiscount(basket, req)
      let discountAmount = '0'
      if (discount > 0) {
        discountAmount = (totalPrice * (discount / 100)).toFixed(2)
        totalPrice -= parseFloat(discountAmount)
      }
      const deliveryMethod = {
        deluxePrice: 0,
        price: 0,
        eta: 5
      }
      if (req.body.orderDetails?.deliveryMethodId) {
        const deliveryMethodFromModel = await DeliveryModel.findOne({ where: { id: req.body.orderDetails.deliveryMethodId } })
        if (deliveryMethodFromModel != null) {
          deliveryMethod.deluxePrice = deliveryMethodFromModel.deluxePrice
          deliveryMethod.price = deliveryMethodFromModel.price
          deliveryMethod.eta = deliveryMethodFromModel.eta
        }
      }
      const deliveryAmount = isDeluxe ? deliveryMethod.deluxePrice : deliveryMethod.price
      totalPrice += deliveryAmount
      if (!(totalPrice >= 0)) {
        res.status(400).json({ status: 'error', error: { message: 'Invalid order total.' } })
        return
      }

      const orderId = security.hash(email).slice(0, 4) + '-' + utils.randomHexString(16)
      try {
        await models.sequelize.transaction(async (transaction) => {
          const claimedItems = await BasketItemModel.destroy({ where: { BasketId: basket.id }, transaction })
          if (claimedItems === 0) {
            throw new CheckoutError(409, 'Your basket is empty.')
          }
          for (const { BasketItem } of basketItems) {
            const stock = await QuantityModel.findOne({ where: { ProductId: BasketItem.ProductId }, transaction })
            if (stock == null) {
              continue
            }
            const [reserved] = stock.quantity >= BasketItem.quantity
              ? await QuantityModel.update({ quantity: stock.quantity - BasketItem.quantity }, { where: { id: stock.id, quantity: stock.quantity }, transaction })
              : [0]
            if (reserved !== 1) {
              throw new CheckoutError(400, 'We are out of stock! Sorry for the inconvenience.')
            }
          }
          const wallet = await WalletModel.findOne({ where: { UserId }, transaction })
          if (paymentId === 'wallet' && (wallet == null || wallet.balance < totalPrice)) {
            throw new CheckoutError(402, 'Insufficient wallet balance.')
          }
          if (wallet != null) {
            const newBalance = wallet.balance - (paymentId === 'wallet' ? totalPrice : 0) + totalPoints
            const [updated] = await WalletModel.update({ balance: newBalance }, { where: { id: wallet.id, balance: wallet.balance }, transaction, validate: false })
            if (updated !== 1) {
              throw new CheckoutError(409, 'Your wallet changed during checkout. Please try again.')
            }
          }
          await basket.update({ coupon: null }, { transaction })
          await db.ordersCollection.insert({
            promotionalAmount: discountAmount,
            paymentId,
            addressId: req.body.orderDetails ? req.body.orderDetails.addressId : null,
            orderId,
            delivered: false,
            UserId,
            email: (email ? email.replace(/[aeiou]/gi, '*') : undefined),
            totalPrice,
            products: basketProducts,
            bonus: totalPoints,
            deliveryPrice: deliveryAmount,
            eta: deliveryMethod.eta.toString()
          })
        })
      } catch (error) {
        await db.ordersCollection.remove({ orderId })
        if (error instanceof CheckoutError) {
          res.status(error.status).json({ status: 'error', error: { message: error.message } })
          return
        }
        throw error
      }

      fs.mkdirSync(orderConfirmationsDir, { recursive: true })
      const { default: PDFDocument } = await import('pdfkit')
      const doc = new PDFDocument()
      const fileWriter = doc.pipe(fs.createWriteStream(path.join(orderConfirmationsDir, `order_${orderId}.pdf`)))
      fileWriter.on('finish', () => {
        res.json({ orderConfirmation: orderId })
      })
      fileWriter.on('error', () => {
        if (!res.headersSent) res.json({ orderConfirmation: orderId })
      })

      doc.font('Times-Roman').fontSize(40).text(config.get<string>('application.name'), { align: 'center' })
      doc.moveTo(70, 115).lineTo(540, 115).stroke()
      doc.moveTo(70, 120).lineTo(540, 120).stroke()
      doc.fontSize(20).moveDown()
      doc.font('Times-Roman').fontSize(20).text(req.__('Order Confirmation'), { align: 'center' })
      doc.fontSize(20).moveDown()
      doc.font('Times-Roman').fontSize(15).text(`${req.__('Customer')}: ${email}`, { align: 'left' })
      doc.font('Times-Roman').fontSize(15).text(`${req.__('Order')} #: ${orderId}`, { align: 'left' })
      doc.moveDown()
      doc.font('Times-Roman').fontSize(15).text(`${req.__('Date')}: ${new Date().toJSON().slice(0, 10)}`, { align: 'left' })
      doc.moveDown()
      doc.moveDown()
      for (const product of basketProducts) {
        doc.text(`${product.quantity}x ${product.name} ${req.__('ea.')} ${product.price} = ${product.total}¤`)
        doc.moveDown()
      }
      doc.moveDown()
      if (discount > 0) {
        doc.text(discount + '% discount from coupon: -' + discountAmount + '¤')
        doc.moveDown()
      }
      doc.text(`${req.__('Delivery Price')}: ${deliveryAmount.toFixed(2)}¤`)
      doc.moveDown()
      doc.font('Helvetica-Bold').fontSize(20).text(`${req.__('Total Price')}: ${totalPrice.toFixed(2)}¤`)
      doc.moveDown()
      doc.font('Helvetica-Bold').fontSize(15).text(`${req.__('Bonus Points Earned')}: ${totalPoints}`)
      doc.font('Times-Roman').fontSize(15).text(`(${req.__('The bonus points from this order will be added 1:1 to your wallet ¤-fund for future purchases!')}`)
      doc.moveDown()
      doc.moveDown()
      doc.font('Times-Roman').fontSize(15).text(req.__('Thank you for your order!'))
      doc.end()
    } catch (error: unknown) {
      next(error)
    }
  }
}

const campaigns = {
  WMNSDY2019: { validOn: new Date('Mar 08, 2019 00:00:00 GMT+0100').getTime(), discount: 75 },
  WMNSDY2020: { validOn: new Date('Mar 08, 2020 00:00:00 GMT+0100').getTime(), discount: 60 },
  WMNSDY2021: { validOn: new Date('Mar 08, 2021 00:00:00 GMT+0100').getTime(), discount: 60 },
  WMNSDY2022: { validOn: new Date('Mar 08, 2022 00:00:00 GMT+0100').getTime(), discount: 60 },
  WMNSDY2023: { validOn: new Date('Mar 08, 2023 00:00:00 GMT+0100').getTime(), discount: 60 },
  ORANGE2020: { validOn: new Date('May 04, 2020 00:00:00 GMT+0100').getTime(), discount: 50 },
  ORANGE2021: { validOn: new Date('May 04, 2021 00:00:00 GMT+0100').getTime(), discount: 40 },
  ORANGE2022: { validOn: new Date('May 04, 2022 00:00:00 GMT+0100').getTime(), discount: 40 },
  ORANGE2023: { validOn: new Date('May 04, 2023 00:00:00 GMT+0100').getTime(), discount: 40 }
}

function calculateApplicableDiscount (basket: BasketModel, req: Request) {
  const discount = security.discountFromCoupon(basket.coupon ?? undefined)
  if (discount) {
    challengeUtils.solveIf(challenges.forgedCouponChallenge, () => { return (discount ?? 0) >= 80 })
    return discount
  } else if (typeof req.body.couponData === 'string') {
    const couponCode = Buffer.from(req.body.couponData, 'base64').toString().split('-')[0]
    const campaign = campaigns[couponCode as keyof typeof campaigns]
    const now = Date.now()
    if (campaign && now >= campaign.validOn && now < campaign.validOn + dayInMs) {
      return campaign.discount
    }
  }
  return 0
}

export function orderConfirmation () {
  return async (req: Request, res: Response) => {
    const UserId = security.authenticatedUsers.from(req)?.data?.id
    const order = UserId ? await db.ordersCollection.findOne({ orderId: String(req.params.id), UserId }) : null
    if (order == null) {
      res.status(404).json({ status: 'error', error: { message: 'Order not found.' } })
      return
    }
    res.sendFile(path.resolve(orderConfirmationsDir, `order_${order.orderId}.pdf`), (error) => {
      if (error != null && !res.headersSent) {
        res.status(404).json({ status: 'error', error: { message: 'Order confirmation not found.' } })
      }
    })
  }
}
