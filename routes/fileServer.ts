/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

const publicFtpFiles = ['legal.md']

export function resolveAllowlistedFile (folder: string, file: string | undefined, allowlist: string[]): string | null {
  if (!file || /[%\\/\0]/.test(file) || file.includes('..') || !allowlist.includes(file)) {
    return null
  }
  const root = path.resolve(folder)
  const resolved = path.resolve(root, file)
  if (!resolved.startsWith(root + path.sep) || path.basename(resolved) !== file) {
    return null
  }
  return resolved
}

export function servePublicFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const resolved = resolveAllowlistedFile('ftp', params.file, publicFtpFiles)
    if (resolved) {
      res.sendFile(resolved)
    } else {
      res.status(403)
      next(new Error('File is not available for download!'))
    }
  }
}
