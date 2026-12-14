/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { UserModel } from '../models/user'
import * as security from '../lib/insecurity'

export function changePassword () {
  return async ({ query, body, headers, connection }: Request, res: Response, next: NextFunction) => {
    if (query.current !== undefined || query.new !== undefined || query.repeat !== undefined) {
      res.status(400).send('Passwords must be sent in the request body, not in the URL.')
      return
    }

    const currentPassword = body?.current
    const newPassword = body?.new
    const repeatPassword = body?.repeat

    if (typeof newPassword !== 'string' || !newPassword || newPassword === 'undefined') {
      res.status(401).send(res.__('Password cannot be empty.'))
      return
    } else if (newPassword !== repeatPassword) {
      res.status(401).send(res.__('New and repeated password do not match.'))
      return
    }

    const token = headers.authorization ? headers.authorization.substr('Bearer='.length) : null
    if (token === null) {
      next(new Error('Blocked illegal activity by ' + connection.remoteAddress))
      return
    }

    const loggedInUser = security.authenticatedUsers.get(token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + connection.remoteAddress))
      return
    }

    try {
      const user = await UserModel.findByPk(loggedInUser.data.id)
      if (!user) {
        res.status(404).send(res.__('User not found.'))
        return
      }

      if (typeof currentPassword !== 'string' || security.hash(currentPassword) !== user.password) {
        res.status(401).send(res.__('Current password is not correct.'))
        return
      }

      await user.update({ password: newPassword })
      res.json({ user: { id: user.id, email: user.email } })
    } catch (error) {
      next(error)
    }
  }
}
