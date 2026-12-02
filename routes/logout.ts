/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function logout () {
  return (req: Request, res: Response) => {
    const bearerToken = utils.jwtFrom(req)
    security.authenticatedUsers.remove(bearerToken)
    if (bearerToken) {
      security.authenticatedUsers.remove(req.cookies?.token)
      security.authenticatedUsers.remove(req.body?.token)
      res.clearCookie('token')
    }
    res.json({ status: 'success' })
  }
}
