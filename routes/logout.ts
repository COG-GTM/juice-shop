/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function logout () {
  return (req: Request, res: Response) => {
    const tokens = new Set([req.cookies?.token, utils.jwtFrom(req)].filter(Boolean))
    for (const token of tokens) {
      security.authenticatedUsers.revoke(token)
    }
    security.clearAuthCookie(res)
    res.status(204).send()
  }
}
