/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import { RecycleModel } from '../models/recycle'

import * as utils from '../lib/utils'

export const getRecycleItem = () => (req: Request, res: Response) => {
  const id = Number(req.params.id)
  if (!Number.isInteger(id)) {
    return res.status(400).json({ status: 'error', data: 'Invalid recycle id.' })
  }
  RecycleModel.findAll({
    where: {
      id,
      UserId: req.body.UserId
    }
  }).then((Recycle) => {
    return res.json(utils.queryResultToJson(Recycle))
  }).catch((_: unknown) => {
    return res.status(500).json({ status: 'error', data: 'Error fetching recycled items. Please try again' })
  })
}

export const blockRecycleItems = () => (req: Request, res: Response) => {
  const errMsg = { err: 'Sorry, this endpoint is not supported.' }
  return res.json(utils.queryResultToJson(errMsg))
}
