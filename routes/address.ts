/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import { ValidationError } from 'sequelize'
import { AddressModel } from '../models/address'

const updatableFields = ['fullName', 'mobileNum', 'zipCode', 'streetAddress', 'city', 'state', 'country'] as const

export function getAddress () {
  return async (req: Request, res: Response) => {
    const addresses = await AddressModel.findAll({ where: { UserId: req.body.UserId } })
    res.status(200).json({ status: 'success', data: addresses })
  }
}

export function getAddressById () {
  return async (req: Request, res: Response) => {
    const address = await AddressModel.findOne({ where: { id: req.params.id, UserId: req.body.UserId } })
    if (address != null) {
      res.status(200).json({ status: 'success', data: address })
    } else {
      res.status(400).json({ status: 'error', data: 'Malicious activity detected.' })
    }
  }
}

export function updateAddressById () {
  return async (req: Request, res: Response) => {
    const where = { id: req.params.id, UserId: req.body.UserId }
    const fields: Record<string, unknown> = {}
    for (const field of updatableFields) {
      if (req.body[field] !== undefined) {
        fields[field] = req.body[field]
      }
    }
    try {
      if (await AddressModel.count({ where }) === 0) {
        res.status(404).json({ message: 'Not Found', errors: [] })
        return
      }
      if (Object.keys(fields).length > 0) {
        await AddressModel.update(fields, { where })
      }
      const address = await AddressModel.findOne({ where })
      if (address == null) {
        res.status(404).json({ message: 'Not Found', errors: [] })
        return
      }
      res.status(200).json({ status: 'success', data: address })
    } catch (error: unknown) {
      if (error instanceof ValidationError) {
        res.status(400).json({ message: error.message, errors: error.errors.map(e => ({ field: e.path, message: e.message })) })
      } else {
        res.status(500).json({ message: 'internal error', errors: [] })
      }
    }
  }
}

export function delAddressById () {
  return async (req: Request, res: Response) => {
    const address = await AddressModel.destroy({ where: { id: req.params.id, UserId: req.body.UserId } })
    if (address) {
      res.status(200).json({ status: 'success', data: 'Address deleted successfully.' })
    } else {
      res.status(400).json({ status: 'error', data: 'Malicious activity detected.' })
    }
  }
}
