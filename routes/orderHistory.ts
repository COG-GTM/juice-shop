/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import { ordersCollection } from '../data/mongodb'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'

async function isVerifiedAccountant (req: Request) {
  const sessionUser = security.authenticatedUsers.from(req)?.data
  if (!sessionUser?.id) {
    return false
  }
  const user = await UserModel.findByPk(sessionUser.id)
  return user?.role === security.roles.accounting && user.email === sessionUser.email && user.password === sessionUser.password
}

export function orderHistory () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const loggedInUser = security.authenticatedUsers.get(req.headers?.authorization?.replace('Bearer ', ''))
    if (loggedInUser?.data?.email && loggedInUser.data.id) {
      const order = await ordersCollection.find({ UserId: loggedInUser.data.id })
      res.status(200).json({ status: 'success', data: order })
    } else {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}

export function allOrders () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (!await isVerifiedAccountant(req)) {
      res.status(403).json({ status: 'error', error: 'Malicious activity detected' })
      return
    }
    const order = await ordersCollection.find()
    res.status(200).json({ status: 'success', data: order.reverse() })
  }
}

export function toggleDeliveryStatus () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (!await isVerifiedAccountant(req)) {
      res.status(403).json({ status: 'error', error: 'Malicious activity detected' })
      return
    }
    const deliveryStatus = !req.body.deliveryStatus
    const eta = deliveryStatus ? '0' : '1'
    await ordersCollection.update({ _id: req.params.id }, { $set: { delivered: deliveryStatus, eta } })
    res.status(200).json({ status: 'success' })
  }
}
