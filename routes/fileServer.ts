/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

const publicFiles = /^(legal\.md|order_[0-9a-f]{4}-[0-9a-f]{16}\.pdf)$/

export function servePublicFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    if (publicFiles.test(file)) {
      res.sendFile(path.resolve('ftp/', file))
    } else {
      res.status(404)
      next(new Error('File not found'))
    }
  }
}
