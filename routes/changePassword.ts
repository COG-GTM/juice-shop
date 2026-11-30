/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { UserModel } from '../models/user'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function sessionUserFor (authorization?: string) {
  const token = authorization ? utils.unquote(authorization.substr('Bearer='.length)) : undefined
  if (!token || !Object.prototype.hasOwnProperty.call(security.authenticatedUsers.tokenMap, token) || !security.verify(token)) {
    return undefined
  }
  return security.authenticatedUsers.tokenMap[token]
}

export function changePassword () {
  return async ({ body, headers, connection }: Request, res: Response, next: NextFunction) => {
    const currentPassword = typeof body?.current === 'string' ? body.current : ''
    const newPassword = typeof body?.new === 'string' ? body.new : ''
    const repeatPassword = typeof body?.repeat === 'string' ? body.repeat : ''

    if (!newPassword) {
      res.status(401).send(res.__('Password cannot be empty.'))
      return
    } else if (newPassword !== repeatPassword) {
      res.status(401).send(res.__('New and repeated password do not match.'))
      return
    }

    const loggedInUser = sessionUserFor(headers.authorization)
    if (!loggedInUser?.data?.id) {
      next(new Error('Blocked illegal activity by ' + connection.remoteAddress))
      return
    }

    try {
      const user = await UserModel.findByPk(loggedInUser.data.id)
      if (!user) {
        res.status(404).send(res.__('User not found.'))
        return
      }

      if (!currentPassword || security.hash(currentPassword) !== user.password) {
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
