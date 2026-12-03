/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as db from '../data/mongodb'

// vuln-code-snippet start noSqlReviewsChallenge forgedReviewChallenge
export function updateProductReviews () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const user = security.authenticatedUsers.from(req)
    if (!user?.data?.email) {
      res.status(401).json({ status: 'error', message: 'Unauthorized' })
      return
    }
    if (typeof req.body?.id !== 'string' || typeof req.body?.message !== 'string') {
      res.status(400).json({ status: 'error', message: 'Invalid review id or message' })
      return
    }

    try {
      const review = await db.reviewsCollection.findOne({ _id: req.body.id })
      if (!review) {
        res.status(404).json({ status: 'error', message: 'Not found' })
        return
      }
      if (review.author !== user.data.email) {
        res.status(403).json({ status: 'error', message: 'You can only edit your own reviews' })
        return
      }
      const result: { modified: number, original: Array<{ author: any }> } = await db.reviewsCollection.update(
        { _id: req.body.id, author: user.data.email },
        { $set: { message: req.body.message } }
      )
      challengeUtils.solveIf(challenges.noSqlReviewsChallenge, () => { return result.modified > 1 }) // vuln-code-snippet hide-line
      challengeUtils.solveIf(challenges.forgedReviewChallenge, () => { return result.original[0] && result.original[0].author !== user.data.email && result.modified === 1 }) // vuln-code-snippet hide-line
      res.json(result)
    } catch (err: unknown) {
      res.status(500).json(err)
    }
  }
}
// vuln-code-snippet end noSqlReviewsChallenge forgedReviewChallenge
