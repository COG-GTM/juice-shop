/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'

import { reviewsCollection } from '../data/mongodb'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

export function createProductReviews () {
  return async (req: Request, res: Response) => {
    const user = security.authenticatedUsers.from(req)
    if (!user?.data?.email) {
      return res.status(401).json({ error: 'Unauthorized' })
    }
    const product = Number(req.params.id)
    if (!Number.isSafeInteger(product) || typeof req.body?.message !== 'string') {
      return res.status(400).json({ error: 'Wrong Params' })
    }

    try {
      await reviewsCollection.insert({
        product,
        message: security.sanitizeSecure(req.body.message),
        author: user.data.email,
        likesCount: 0,
        likedBy: []
      })
      return res.status(201).json({ status: 'success' })
    } catch (err: unknown) {
      logger.error(`Could not create product review: ${utils.getErrorMessage(err)}`)
      return res.status(500).json({ error: 'Could not create review' })
    }
  }
}
