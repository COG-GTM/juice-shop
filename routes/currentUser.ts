/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import * as security from '../lib/insecurity'

const publicUserFields = ['id', 'email', 'lastLoginIp', 'profileImage'] as const
type PublicUserField = typeof publicUserFields[number]

function isPublicUserField (field: string): field is PublicUserField {
  return (publicUserFields as readonly string[]).includes(field)
}

export function retrieveLoggedInUser () {
  return (req: Request, res: Response) => {
    let response: any
    const emptyUser = { id: undefined, email: undefined, lastLoginIp: undefined, profileImage: undefined }
    try {
      if (security.verify(req.cookies.token)) {
        const user = security.authenticatedUsers.get(req.cookies.token)

        const fieldsParam = req.query?.fields
        const fields: readonly PublicUserField[] = fieldsParam === undefined || fieldsParam === ''
          ? publicUserFields
          : typeof fieldsParam === 'string' ? fieldsParam.split(',').map(f => f.trim()).filter(isPublicUserField) : []

        const baseUser: Partial<Record<PublicUserField, unknown>> = {}
        for (const field of fields) {
          baseUser[field] = user?.data?.[field]
        }

        response = { user: baseUser }
      } else {
        response = { user: emptyUser }
      }
    } catch (err) {
      response = { user: emptyUser }
    }
    res.json(response)
  }
}
