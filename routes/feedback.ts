/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { FeedbackModel } from '../models/feedback'
import * as security from '../lib/insecurity'

export function ensureFeedbackDeletionAllowed () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const user = security.authenticatedUsers.from(req)?.data
    if (user === undefined) {
      res.status(401).json({ status: 'error', message: 'Unauthorized' })
      return
    }
    if (user.role === security.roles.admin) {
      next()
      return
    }
    const feedback = await FeedbackModel.findByPk(req.params.id)
    if (feedback?.UserId != null && feedback.UserId === user.id) {
      next()
    } else {
      res.status(403).json({ status: 'error', message: 'Malicious activity detected' })
    }
  }
}
