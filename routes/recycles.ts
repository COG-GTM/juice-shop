/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type RequestHandler, type Response } from 'express'
import { RecycleModel } from '../models/recycle'

import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export const getRecycleItem = (): RequestHandler[] => [
  security.isAuthorized(),
  (req: Request, res: Response) => {
    const user = security.authenticatedUsers.from(req)
    if (!user) return res.status(401).json({ error: 'Unauthorized' })
    const id = Number(req.params.id)
    if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: 'Wrong Param' })

    RecycleModel.findAll({
      where: {
        id,
        UserId: user.data.id
      }
    }).then((Recycle) => {
      return res.send(utils.queryResultToJson(Recycle))
    }).catch((_: unknown) => {
      return res.send('Error fetching recycled items. Please try again')
    })
  }
]

export const blockRecycleItems = () => (req: Request, res: Response) => {
  const errMsg = { err: 'Sorry, this endpoint is not supported.' }
  return res.send(utils.queryResultToJson(errMsg))
}
