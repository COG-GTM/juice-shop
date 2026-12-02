/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import { RecycleModel } from '../models/recycle'

import * as utils from '../lib/utils'
import * as security from '../lib/insecurity'

export const getRecycleItem = () => (req: Request, res: Response) => {
  const user = security.authenticatedUsers.from(req)
  if (!user?.data?.id) {
    return res.status(401).json({ status: 'error', message: 'Unauthorized' })
  }
  const id = Number(req.params.id)
  if (!Number.isInteger(id)) {
    return res.status(400).json({ status: 'error', message: 'Invalid recycle id' })
  }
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

export const blockRecycleItems = () => (req: Request, res: Response) => {
  const errMsg = { err: 'Sorry, this endpoint is not supported.' }
  return res.send(utils.queryResultToJson(errMsg))
}
