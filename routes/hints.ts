/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { HintModel } from '../models/hint'

export function unlockHint () {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      const hint = await HintModel.findByPk(req.params.id)
      if (hint == null) {
        res.status(404).json({ status: 'error', message: 'Not found' })
        return
      }
      await hint.update({ unlocked: true })
      const data = hint.toJSON()
      res.json({ status: 'success', data: { ...data, text: req.__(data.text) } })
    } catch (error) {
      next(error)
    }
  }
}
