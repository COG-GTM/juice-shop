/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { BasketItemModel } from '../models/basketitem'
import { QuantityModel } from '../models/quantity'
import { BasketModel } from '../models/basket'
import * as challengeUtils from '../lib/challengeUtils'

import * as utils from '../lib/utils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'

interface RequestWithRawBody extends Request {
  rawBody: string
}

export function addBasketItem () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const result: Array<{ key: string, value: any }> = utils.parseJsonCustom((req as RequestWithRawBody).rawBody)
    const keys = result.map(({ key }) => key)
    if (new Set(keys).size !== keys.length) {
      res.status(400).json({ error: 'Duplicate keys are not allowed.' })
      return
    }
    const body = Object.fromEntries(result.map(({ key, value }) => [key, value]))

    const user = security.authenticatedUsers.from(req)
    try {
      const bid = user?.bid ?? (user?.data?.id ? (await BasketModel.findOne({ where: { UserId: user.data.id } }))?.id : undefined)
      if (body.BasketId != null && body.BasketId !== 'undefined' && Number(bid) !== Number(body.BasketId)) {
        res.status(401).send('{\'error\' : \'Invalid BasketId\'}')
        return
      }
      const basketItemInstance = BasketItemModel.build({
        ProductId: body.ProductId,
        BasketId: bid as number,
        quantity: body.quantity
      })
      const addedBasketItem = await basketItemInstance.save()
      res.json({ status: 'success', data: addedBasketItem })
    } catch (error) {
      next(error)
    }
  }
}

export function quantityCheckBeforeBasketItemAddition () {
  return (req: Request, res: Response, next: NextFunction) => {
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
      challengeUtils.solveIf(challenges.basketManipulateChallenge, () => { return user && req.body.BasketId && user.bid != req.body.BasketId }) // eslint-disable-line eqeqeq
      if (item != null && (await BasketModel.findOne({ where: { id: item.BasketId } }))?.UserId !== user?.data?.id) {
        res.status(403).json({ error: 'Invalid BasketItem' })
        return
      }
      if (req.body.quantity !== undefined) {
        if (item == null) {
          throw new Error('No such item found!')
        }
        await quantityCheck(req, res, next, item.ProductId, req.body.quantity)
      } else {
        next()
      }
    } catch (error) {
      next(error)
    }
  }
}

async function quantityCheck (req: Request, res: Response, next: NextFunction, id: number, requestedQuantity: unknown) {
  const quantity = Number(requestedQuantity)
  if (!Number.isInteger(quantity) || quantity < 1) {
    res.status(400).json({ error: 'Quantity must be a positive whole number.' })
    return
  }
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
