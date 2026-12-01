/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { BasketItemModel } from '../models/basketitem'
import { BasketModel } from '../models/basket'
import { QuantityModel } from '../models/quantity'
import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'

type AuthenticatedUser = ReturnType<typeof security.authenticatedUsers.from>

export function addBasketItem () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const user = security.verifiedAuthenticatedUser(req)
    const basketId = await ownBasketId(user)
    const requestedBasketId = req.body.BasketId
    const hasRequestedBasketId = requestedBasketId !== undefined && requestedBasketId !== null && requestedBasketId !== '' && requestedBasketId !== 'undefined'
    challengeUtils.solveIf(challenges.basketManipulateChallenge, () => { return user != null && hasRequestedBasketId && Number(requestedBasketId) !== basketId })

    if (basketId == null || (hasRequestedBasketId && Number(requestedBasketId) !== basketId)) {
      res.status(401).json({ error: 'Invalid BasketId' })
      return
    }

    const basketItemInstance = BasketItemModel.build({
      ProductId: req.body.ProductId,
      BasketId: basketId,
      quantity: req.body.quantity
    })
    try {
      const addedBasketItem = await basketItemInstance.save()
      res.json({ status: 'success', data: addedBasketItem })
    } catch (error) {
      next(error)
    }
  }
}

async function ownBasketId (user: AuthenticatedUser) {
  if (user?.data?.id == null) {
    return undefined
  }
  if (user.bid != null && await ownsBasket(user, Number(user.bid))) {
    return Number(user.bid)
  }
  const basket = await BasketModel.findOne({ where: { UserId: user.data.id } })
  return basket?.id
}

async function ownsBasket (user: AuthenticatedUser, basketId: number | null | undefined) {
  if (user?.data?.id == null || basketId == null) {
    return false
  }
  return await BasketModel.findOne({ where: { id: basketId, UserId: user.data.id } }) != null
}

export function quantityCheckBeforeBasketItemAddition () {
  return (req: Request, res: Response, next: NextFunction) => {
    void quantityCheck(req, res, next, req.body.ProductId, req.body.quantity).catch((error: Error) => {
      next(error)
    })
  }
}

async function findOwnBasketItem (req: Request, userId: number) {
  const item = await BasketItemModel.findOne({ where: { id: req.params.id } })
  if (item?.BasketId == null) {
    return null
  }
  const basket = await BasketModel.findOne({ where: { id: item.BasketId, UserId: userId } })
  return basket != null ? item : null
}

interface BasketItemListContext {
  instance: Array<{ BasketId?: number | null }>
  continue: any
  ownListOffset?: number
}

export function deferOffsetUntilOwnBasketItemsFiltered () {
  return (req: Request, res: Response, context: BasketItemListContext) => {
    const count = Number(req.query.count) || 100
    context.ownListOffset = (Number(req.query.offset) || 0) + (Number(req.query.page) * count || 0)
    delete req.query.offset
    delete req.query.page
    return context.continue
  }
}

export function onlyOwnBasketItemsInList () {
  return async (req: Request, res: Response, context: BasketItemListContext) => {
    const userId = security.verifiedAuthenticatedUser(req)?.data?.id
    if (userId == null) {
      context.instance = []
      return context.continue
    }
    const baskets = await BasketModel.findAll({ where: { UserId: userId }, attributes: ['id'] })
    const ownBasketIds = new Set(baskets.map(({ id }) => id))
    context.instance = context.instance
      .filter(item => item.BasketId != null && ownBasketIds.has(item.BasketId))
      .slice(Math.max(context.ownListOffset ?? 0, 0))
    return context.continue
  }
}

export function checkBasketItemOwnership () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const user = security.verifiedAuthenticatedUser(req)
      if (user?.data?.id == null) {
        res.status(401).json({ error: 'Unauthorized' })
        return
      }
      if (await findOwnBasketItem(req, user.data.id) == null) {
        res.status(404).json({ error: 'No such item found!' })
        return
      }
      next()
    } catch (error) {
      next(error)
    }
  }
}

export function quantityCheckBeforeBasketItemUpdate () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const user = security.verifiedAuthenticatedUser(req)
      if (user?.data?.id == null) {
        res.status(401).json({ error: 'Unauthorized' })
        return
      }
      const item = await findOwnBasketItem(req, user.data.id)
      if (item == null) {
        res.status(404).json({ error: 'No such item found!' })
        return
      }
      const rawQuantity = req.body?.quantity
      const quantity = typeof rawQuantity === 'string' && /^-?\d+$/.test(rawQuantity) ? Number(rawQuantity) : rawQuantity
      const otherFields = Object.keys(req.body ?? {}).filter(key => key !== 'quantity' && key !== 'UserId')
      if (otherFields.length > 0 || !Number.isSafeInteger(quantity)) {
        res.status(400).json({ error: 'Only the quantity of a basket item can be updated.' })
        return
      }
      req.body = { quantity }
      if (quantity) {
        await quantityCheck(req, res, next, item.ProductId, quantity)
      } else {
        next()
      }
    } catch (error) {
      next(error)
    }
  }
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
