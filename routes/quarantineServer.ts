/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

export function serveQuarantineFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    if (/^[\w.-]+$/.test(file) && !file.includes('..')) {
      res.sendFile(file, { root: path.resolve('ftp/quarantine/') })
    } else {
      res.status(403)
      next(new Error('Invalid file name!'))
    }
  }
}
