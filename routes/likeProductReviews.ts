/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import * as db from '../data/mongodb'

// MarsDB updates are read-modify-write without isolation, so likes on the same review are serialized
const pendingLikes = new Map<string, Promise<unknown>>()
const queuedLikes = new Set<string>()

async function serializedPerReview<T> (id: string, task: () => Promise<T>): Promise<T> {
  const previous = pendingLikes.get(id) ?? Promise.resolve()
  const current = previous.then(task)
  const tail = current.catch(() => {})
  pendingLikes.set(id, tail)
  try {
    return await current
  } finally {
    if (pendingLikes.get(id) === tail) {
      pendingLikes.delete(id)
    }
  }
}

export function likeProductReviews () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const id = req.body.id
    const user = security.authenticatedUsers.from(req)
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' })
    }
    if (typeof id !== 'string') {
      return res.status(400).json({ error: 'Wrong Params' })
    }
    const email = user.data.email
    const likeKey = JSON.stringify([id, email])
    if (queuedLikes.has(likeKey)) {
      return res.status(403).json({ error: 'Not allowed' })
    }
    queuedLikes.add(likeKey)

    try {
      const outcome = await serializedPerReview(id, async () => {
        const review = await db.reviewsCollection.findOne({ _id: id })
        if (!review) {
          return { status: 404, body: { error: 'Not found' } }
        }
        if (review.likedBy.includes(email)) {
          return { status: 403, body: { error: 'Not allowed' } }
        }
        const result = await db.reviewsCollection.update(
          { _id: id },
          { $inc: { likesCount: 1 }, $push: { likedBy: email } }
        )
        return { status: 200, body: result }
      })
      res.status(outcome.status).json(outcome.body)
    } catch (err) {
      res.status(500).json({ error: 'Internal error' })
    } finally {
      queuedLikes.delete(likeKey)
    }
  }
}
