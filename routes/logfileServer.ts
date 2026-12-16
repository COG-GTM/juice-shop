/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

export function serveLogFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file
    const root = path.resolve('logs')
    const resolved = path.resolve(root, file)

    if (!/[\\/%\0]/.test(file) && !file.includes('..') && path.dirname(resolved) === root) {
      res.sendFile(resolved)
    } else {
      res.status(403)
      next(new Error('File names cannot contain path separators!'))
    }
  }
}
