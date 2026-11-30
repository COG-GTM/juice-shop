/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { BasketItemModel } from '../models/basketitem'
import { QuantityModel } from '../models/quantity'

import * as utils from '../lib/utils'
import * as security from '../lib/insecurity'

interface RequestWithRawBody extends Request {
  rawBody: string
}

export function addBasketItem () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const { productIds, basketIds, quantities } = parseBasketItemKeys(req)
    const user = security.authenticatedUsers.from(req)
    const bodyError = basketItemBodyError(req)
    if (bodyError) {
      res.status(400).json({ error: bodyError })
    } else if (!isOwnBasket(user, basketIds[0])) {
      res.status(401).send('{\'error\' : \'Invalid BasketId\'}')
    } else {
      const basketItem = {
        ProductId: productIds[0],
        BasketId: basketIds[0],
        quantity: quantities[0]
      }

      const basketItemInstance = BasketItemModel.build(basketItem)
      try {
        const addedBasketItem = await basketItemInstance.save()
        res.json({ status: 'success', data: addedBasketItem })
      } catch (error) {
        next(error)
      }
    }
  }
}

export function quantityCheckBeforeBasketItemAddition () {
  return (req: Request, res: Response, next: NextFunction) => {
    const bodyError = basketItemBodyError(req)
    if (bodyError) {
      res.status(400).json({ error: bodyError })
      return
    }
    void quantityCheck(req, res, next, req.body.ProductId, req.body.quantity).catch((error: Error) => {
      next(error)
    })
  }
}
export function quantityCheckBeforeBasketItemUpdate () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const item = await BasketItemModel.findOne({ where: { id: req.params.id } })
      const user = security.authenticatedUsers.from(req)
      if (item != null && !isOwnBasket(user, item.BasketId)) {
        res.status(404).json({ status: 'error', message: 'Not Found' })
        return
      }
      delete req.body.BasketId
      if (req.body.quantity) {
        if (item == null) {
          throw new Error('No such item found!')
        }
        void quantityCheck(req, res, next, item.ProductId, req.body.quantity)
      } else {
        next()
      }
    } catch (error) {
      next(error)
    }
  }
}

export function restrictToOwnBasket () {
  return (req: Request, res: Response, context: { criteria: Record<string, unknown>, continue: unknown, error: (status: number, message: string) => unknown }) => {
    const user = security.authenticatedUsers.from(req)
    if (!user?.bid) {
      return context.error(403, 'Invalid BasketId')
    }
    delete req.query.BasketId
    context.criteria.BasketId = user.bid
    return context.continue
  }
}

function parseBasketItemKeys (req: Request) {
  const result = utils.parseJsonCustom((req as RequestWithRawBody).rawBody)
  const productIds = []
  const basketIds = []
  const quantities = []
  for (let i = 0; i < result.length; i++) {
    if (result[i].key === 'ProductId') {
      productIds.push(result[i].value)
    } else if (result[i].key === 'BasketId') {
      basketIds.push(result[i].value)
    } else if (result[i].key === 'quantity') {
      quantities.push(result[i].value)
    }
  }
  return { productIds, basketIds, quantities }
}

function basketItemBodyError (req: Request) {
  const { productIds, basketIds, quantities } = parseBasketItemKeys(req)
  if (productIds.length > 1 || basketIds.length > 1 || quantities.length > 1) {
    return 'Duplicate keys are not allowed'
  }
  if (['ProductId', 'BasketId', 'quantity'].some(key => typeof req.body[key] === 'object' && req.body[key] !== null)) {
    return 'ProductId, BasketId and quantity must be single values'
  }
  return null
}

function isOwnBasket (user: { bid?: number } | undefined, basketId: unknown) {
  return user?.bid !== undefined && basketId !== undefined && basketId !== null && Number(basketId) === Number(user.bid)
}

async function quantityCheck (req: Request, res: Response, next: NextFunction, id: number, quantity: number) {
  const product = await QuantityModel.findOne({ where: { ProductId: id } })
  if (product == null) {
    throw new Error('No such product found!')
  }

  // is product limited per user and order, except if user is deluxe?
  if (!product.limitPerUser || (product.limitPerUser && product.limitPerUser >= quantity) || security.isDeluxe(req)) {
    if (product.quantity >= quantity) { // enough in stock?
      next()
    } else {
      res.status(400).json({ error: res.__('We are out of stock! Sorry for the inconvenience.') })
    }
  } else {
    res.status(400).json({ error: res.__('You can order only up to {{quantity}} items of this product.', { quantity: product.limitPerUser.toString() }) })
  }
}
