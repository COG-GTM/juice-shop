/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { type Review } from 'data/types'
import * as db from '../data/mongodb'
import * as utils from '../lib/utils'

// Blocking sleep function as in native MongoDB
// @ts-expect-error FIXME Type safety broken for global object
global.sleep = (time: number) => {
  // Ensure that users don't accidentally dos their servers for too long
  if (time > 2000) {
    time = 2000
  }
  const stop = new Date().getTime()
  while (new Date().getTime() < stop + time) {
    ;
  }
}

export function showProductReviews () {
  return (req: Request, res: Response, next: NextFunction) => {
    const id = Number(req.params.id)
    if (!Number.isSafeInteger(id)) {
      res.status(400).json({ error: 'Wrong Params' })
      return
    }

    // Measure how long the query takes, to check if there was a nosql dos attack
    const t0 = new Date().getTime()

    db.reviewsCollection.find({ product: id }).then((reviews: Array<Review & { _id: string, product: number, message: string, likesCount: number }>) => {
      const t1 = new Date().getTime()
      challengeUtils.solveIf(challenges.noSqlCommandChallenge, () => { return (t1 - t0) > 2000 })
      const user = security.authenticatedUsers.from(req)
      const email = user?.data?.email
      const publicReviews = reviews.map(({ _id, product, message, author, likesCount, likedBy }) => ({
        _id,
        product,
        message,
        author: author === email || author.indexOf('@') < 1 ? author : `${author.charAt(0)}***`,
        likesCount,
        liked: email === undefined || likedBy.includes(email)
      }))
      res.json(utils.queryResultToJson(publicReviews))
    }, () => {
      res.status(400).json({ error: 'Wrong Params' })
    })
  }
}
