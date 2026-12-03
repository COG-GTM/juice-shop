/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import config from 'config'
import { type Request, type Response } from 'express'

import * as utils from '../lib/utils'

export function appInfo () {
  return (_req: Request, res: Response) => {
    res.json({
      name: config.get<string>('application.name'),
      version: config.get('application.showVersionNumber') ? utils.version() : '',
      environment: process.env.NODE_ENV ?? ''
    })
  }
}
