/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { isIP } from 'node:net'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

function normalizeIp (ip: string) {
  const simple = utils.toSimpleIpAddress(ip)
  return isIP(simple) !== 0 ? simple : ip
}

function clientIp (req: Request) {
  const remoteAddress = req.socket.remoteAddress ?? ''
  const trustProxy = req.app.get('trust proxy fn')
  let headerIp = req.headers['true-client-ip']
  if (Array.isArray(headerIp)) {
    headerIp = headerIp[0]
  }
  headerIp = headerIp?.trim()
  if (headerIp && isIP(headerIp) !== 0 && typeof trustProxy === 'function' && trustProxy(remoteAddress, 0) === true) {
    return normalizeIp(headerIp)
  }
  const ip = req.ip ?? ''
  return normalizeIp(isIP(ip) !== 0 ? ip : remoteAddress)
}

export function saveLoginIp () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const loggedInUser = security.authenticatedUsers.from(req)
    if (loggedInUser !== undefined) {
      try {
        const user = await UserModel.findByPk(loggedInUser.data.id)
        const updatedUser = await user?.update({ lastLoginIp: clientIp(req) })
        res.json(updatedUser)
      } catch (error) {
        next(error)
      }
    } else {
      res.sendStatus(401)
    }
  }
}
