/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

import * as utils from '../lib/utils'
import * as security from '../lib/insecurity'
import * as db from '../data/mongodb'

const publicFiles = new Set(['legal.md'])
const orderConfirmationPattern = /^order_([0-9a-f]{4}-[0-9a-f]{16})\.pdf$/

export function servePublicFiles () {
  return async ({ params, headers, cookies }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    if (!/^[\w.-]+$/.test(file)) {
      res.status(403)
      next(new Error('Invalid file name!'))
      return
    }

    if (publicFiles.has(file)) {
      res.sendFile(file, { root: path.resolve('ftp/') })
      return
    }

    const orderId = orderConfirmationPattern.exec(file)?.[1]
    if (orderId !== undefined) {
      const token = utils.jwtFrom({ headers }) ?? cookies?.token
      const user = token ? security.authenticatedUsers.get(token)?.data : undefined
      if (user?.email) {
        try {
          const order = await db.ordersCollection.findOne({ orderId })
          if (order?.email === user.email.replace(/[aeiou]/gi, '*')) {
            res.sendFile(file, { root: path.resolve('ftp/') })
            return
          }
        } catch (err) {
          next(err)
          return
        }
      }
    }

    res.status(403)
    next(new Error('Access to this file is not allowed!'))
  }
}
