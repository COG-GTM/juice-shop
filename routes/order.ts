/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import path from 'node:path'
import config from 'config'
import { type Request, type Response, type NextFunction } from 'express'
import { Op } from 'sequelize'

import { challenges, products } from '../data/datacache'
import * as challengeUtils from '../lib/challengeUtils'
import { BasketItemModel } from '../models/basketitem'
import { DeliveryModel } from '../models/delivery'
import { QuantityModel } from '../models/quantity'
import { ProductModel } from '../models/product'
import { BasketModel } from '../models/basket'
import { WalletModel } from '../models/wallet'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'
import * as db from '../data/mongodb'
import logger from '../lib/logger'

interface Product {
  quantity: number
  id?: number
  name: string
  price: number
  total: number
  bonus: number
}

let checkoutQueue: Promise<unknown> = Promise.resolve()

async function serialized<T> (task: () => Promise<T>): Promise<T> {
  const result = checkoutQueue.then(task, task)
  checkoutQueue = result.catch(() => {})
  return await result
}

export function placeOrder () {
  return (req: Request, res: Response, next: NextFunction) => {
    checkout(req, res).catch((error: unknown) => {
      if (!res.headersSent) next(error)
    })
  }
}

async function checkout (req: Request, res: Response) {
  const id = req.params.id
  const basket = await BasketModel.findOne({ where: { id }, include: [{ model: ProductModel, paranoid: false, as: 'Products' }] })
  if (basket == null) {
    throw new Error(`Basket with id=${id} does not exist.`)
  }
  const customer = security.authenticatedUsers.from(req)
  const email = customer ? customer.data ? customer.data.email : '' : ''
  const orderId = security.hash(email).slice(0, 4) + '-' + utils.randomHexString(16)
  const date = new Date().toJSON().slice(0, 10)

  let totalPrice = 0
  const basketProducts: Product[] = []
  const basketItems: Array<{ id: number, ProductId: number, quantity: number }> = []
  let totalPoints = 0
  for (const { BasketItem, price, deluxePrice, name, id } of basket.Products ?? []) {
    if (BasketItem != null) {
      challengeUtils.solveIf(challenges.christmasSpecialChallenge, () => { return BasketItem.ProductId === products.christmasSpecial.id })
      if (!Number.isSafeInteger(BasketItem.quantity)) {
        throw new Error(`Invalid quantity for basket item ${BasketItem.id}.`)
      }
      const itemPrice = security.isDeluxe(req) ? deluxePrice : price
      const itemTotal = itemPrice * BasketItem.quantity
      const itemBonus = Math.round(itemPrice / 10) * BasketItem.quantity
      basketItems.push({ id: BasketItem.id, ProductId: BasketItem.ProductId, quantity: BasketItem.quantity })
      basketProducts.push({
        quantity: BasketItem.quantity,
        id,
        name: req.__(name),
        price: itemPrice,
        total: itemTotal,
        bonus: itemBonus
      })
      totalPrice += itemTotal
      totalPoints += itemBonus
    }
  }
  if (basketItems.length === 0) {
    throw new Error(`Basket with id=${id} is empty.`)
  }
  const discount = calculateApplicableDiscount(basket, req) ?? 0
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
  const deliveryAmount = security.isDeluxe(req) ? deliveryMethod.deluxePrice : deliveryMethod.price
  totalPrice += deliveryAmount

  challengeUtils.solveIf(challenges.negativeOrderChallenge, () => { return totalPrice < 0 })

  const sequelize = BasketModel.sequelize
  if (sequelize == null) {
    throw new Error('Database is not initialized.')
  }
  await serialized(async () => {
    await sequelize.transaction(async (transaction) => {
      const currentItems = await BasketItemModel.findAll({ where: { BasketId: id }, transaction })
      const unchanged = currentItems.length === basketItems.length && basketItems.every(item =>
        currentItems.some(current => current.id === item.id && current.ProductId === item.ProductId && current.quantity === item.quantity))
      if (!unchanged) {
        throw new Error('Basket was modified during checkout.')
      }
      if (req.body.UserId) {
        if (req.body.orderDetails && req.body.orderDetails.paymentId === 'wallet') {
          const [debited] = await WalletModel.update(
            { balance: sequelize.literal(`balance - ${sequelize.escape(totalPrice)}`) },
            { where: { UserId: req.body.UserId, balance: { [Op.gte]: totalPrice } }, transaction }
          )
          if (debited === 0) {
            throw new Error('Insufficient wallet balance.')
          }
        }
        await WalletModel.increment({ balance: totalPoints }, { where: { UserId: req.body.UserId }, transaction })
      }
      for (const item of basketItems) {
        await QuantityModel.increment({ quantity: -item.quantity }, { where: { ProductId: item.ProductId }, transaction })
      }
      await basket.update({ coupon: null }, { transaction })
      await BasketItemModel.destroy({ where: { BasketId: id }, transaction })
    })
  })

  await db.ordersCollection.insert({
    promotionalAmount: discountAmount,
    paymentId: req.body.orderDetails ? req.body.orderDetails.paymentId : null,
    addressId: req.body.orderDetails ? req.body.orderDetails.addressId : null,
    orderId,
    delivered: false,
    email: (email ? email.replace(/[aeiou]/gi, '*') : undefined),
    totalPrice,
    products: basketProducts,
    bonus: totalPoints,
    deliveryPrice: deliveryAmount,
    eta: deliveryMethod.eta.toString()
  })

  try {
    await writeInvoice(req, `order_${orderId}.pdf`, { email, orderId, date, basketProducts, discount, discountAmount, deliveryAmount, totalPrice, totalPoints })
  } catch (error) {
    logger.error(`Invoice could not be written: ${utils.getErrorMessage(error)}`)
  }
  res.json({ orderConfirmation: orderId })
}

interface Invoice {
  email: string
  orderId: string
  date: string
  basketProducts: Product[]
  discount: number
  discountAmount: string
  deliveryAmount: number
  totalPrice: number
  totalPoints: number
}

async function writeInvoice (req: Request, pdfFile: string, invoice: Invoice) {
  const { default: PDFDocument } = await import('pdfkit')
  const filePath = path.join('ftp/', pdfFile)
  const doc = new PDFDocument()
  const fileWriter = fs.createWriteStream(filePath)

  await new Promise<void>((resolve, reject) => {
    const fail = (error: unknown) => {
      doc.unpipe(fileWriter)
      fileWriter.destroy()
      fs.rm(filePath, { force: true }, () => { reject(error) })
    }
    doc.on('error', fail)
    fileWriter.on('error', fail)
    fileWriter.on('finish', resolve)
    doc.pipe(fileWriter)

    try {
      doc.font('Times-Roman').fontSize(40).text(config.get<string>('application.name'), { align: 'center' })
      doc.moveTo(70, 115).lineTo(540, 115).stroke()
      doc.moveTo(70, 120).lineTo(540, 120).stroke()
      doc.fontSize(20).moveDown()
      doc.font('Times-Roman').fontSize(20).text(req.__('Order Confirmation'), { align: 'center' })
      doc.fontSize(20).moveDown()
      doc.font('Times-Roman').fontSize(15).text(`${req.__('Customer')}: ${invoice.email}`, { align: 'left' })
      doc.font('Times-Roman').fontSize(15).text(`${req.__('Order')} #: ${invoice.orderId}`, { align: 'left' })
      doc.moveDown()
      doc.font('Times-Roman').fontSize(15).text(`${req.__('Date')}: ${invoice.date}`, { align: 'left' })
      doc.moveDown()
      doc.moveDown()
      for (const { quantity, name, price, total } of invoice.basketProducts) {
        doc.text(`${quantity}x ${name} ${req.__('ea.')} ${price} = ${total}¤`)
        doc.moveDown()
      }
      doc.moveDown()
      if (invoice.discount > 0) {
        doc.text(invoice.discount + '% discount from coupon: -' + invoice.discountAmount + '¤')
        doc.moveDown()
      }
      doc.text(`${req.__('Delivery Price')}: ${invoice.deliveryAmount.toFixed(2)}¤`)
      doc.moveDown()
      doc.font('Helvetica-Bold').fontSize(20).text(`${req.__('Total Price')}: ${invoice.totalPrice.toFixed(2)}¤`)
      doc.moveDown()
      doc.font('Helvetica-Bold').fontSize(15).text(`${req.__('Bonus Points Earned')}: ${invoice.totalPoints}`)
      doc.font('Times-Roman').fontSize(15).text(`(${req.__('The bonus points from this order will be added 1:1 to your wallet ¤-fund for future purchases!')}`)
      doc.moveDown()
      doc.moveDown()
      doc.font('Times-Roman').fontSize(15).text(req.__('Thank you for your order!'))
      doc.end()
    } catch (error: unknown) {
      fail(error)
    }
  })
}

function calculateApplicableDiscount (basket: BasketModel, req: Request) {
  const discount = security.discountFromCoupon(basket.coupon ?? undefined)
  if (discount) {
    challengeUtils.solveIf(challenges.forgedCouponChallenge, () => { return (discount ?? 0) >= 80 })
    return discount
  } else if (req.body.couponData) {
    const couponData = Buffer.from(req.body.couponData, 'base64').toString().split('-')
    const couponCode = couponData[0]
    const couponDate = Number(couponData[1])
    const campaign = campaigns[couponCode as keyof typeof campaigns]

    if (campaign && couponDate == campaign.validOn) { // eslint-disable-line eqeqeq
      challengeUtils.solveIf(challenges.manipulateClockChallenge, () => { return campaign.validOn < new Date().getTime() })
      return campaign.discount
    }
  }
  return 0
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
