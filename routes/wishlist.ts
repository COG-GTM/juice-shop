/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import { WishlistModel } from '../models/wishlist'
import { ProductModel } from '../models/product'

export function getWishlist () {
  return async (req: Request, res: Response) => {
    const items = await WishlistModel.findAll({
      where: { UserId: req.body.UserId },
      include: [{ model: ProductModel, as: 'Product' }]
    })
    for (const item of items) {
      const product = (item as WishlistModel & { Product?: ProductModel }).Product
      if (product != null) {
        product.name = req.__(product.name)
        product.description = req.__(product.description)
      }
    }
    res.status(200).json({ status: 'success', data: items })
  }
}

export function addWishlistItem () {
  return async (req: Request, res: Response) => {
    const rawProductId: unknown = req.body.ProductId
    const ProductId = typeof rawProductId === 'number' || typeof rawProductId === 'string' ? Number(rawProductId) : NaN
    if (!Number.isInteger(ProductId) || ProductId <= 0) {
      res.status(400).json({ status: 'error', data: 'A valid ProductId is required.' })
      return
    }
    const product = await ProductModel.findByPk(ProductId)
    if (product == null) {
      res.status(404).json({ status: 'error', data: 'Product not found.' })
      return
    }
    const [item, created] = await WishlistModel.findOrCreate({
      where: { UserId: req.body.UserId, ProductId }
    })
    if (!created) {
      res.status(409).json({ status: 'error', data: 'Product is already on your wishlist.' })
      return
    }
    res.status(201).json({ status: 'success', data: item })
  }
}

export function delWishlistItemById () {
  return async (req: Request, res: Response) => {
    const deleted = await WishlistModel.destroy({ where: { id: req.params.id, UserId: req.body.UserId } })
    if (deleted) {
      res.status(200).json({ status: 'success', data: 'Wishlist item removed successfully.' })
    } else {
      res.status(404).json({ status: 'error', data: 'Wishlist item not found.' })
    }
  }
}
