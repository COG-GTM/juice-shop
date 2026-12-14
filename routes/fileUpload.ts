/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { Readable, pipeline } from 'node:stream'
import unzipper from 'unzipper'
import { type NextFunction, type Request, type Response } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

const complaintsFolder = path.resolve('uploads/complaints')
const maxZipEntries = 100
const maxZipBytes = 10 * 1024 * 1024

function ensureFileIsPassed ({ file }: Request, res: Response, next: NextFunction) {
  if (file != null) {
    next()
  } else {
    return res.status(400).json({ error: 'File is not passed' })
  }
}

function handleZipFileUpload ({ file }: Request, res: Response, next: NextFunction) {
  if (utils.endsWith(file?.originalname.toLowerCase(), '.zip')) {
    if (((file?.buffer) != null) && utils.isChallengeEnabled(challenges.fileWriteChallenge)) {
      let entries = 0
      let extractedBytes = 0
      const parser = unzipper.Parse()
      parser.on('entry', function (entry: any) {
        const target = path.join(complaintsFolder, crypto.createHash('sha256').update(String(entry.path)).digest('hex') + '.upload')
        entries++
        if (entries > maxZipEntries) {
          parser.destroy(new Error('Archive has too many entries'))
          return
        }
        if (entry.type !== 'File') {
          entry.autodrain()
          return
        }
        const partial = path.join(complaintsFolder, crypto.randomUUID() + '.part')
        let aborted = false
        const output = fs.createWriteStream(partial)
        output.on('error', function (err) {
          aborted = true
          fs.unlink(partial, () => {})
          logger.warn('Error extracting complaint archive: ' + utils.getErrorMessage(err))
        })
        output.on('close', function () {
          if (!aborted) fs.rename(partial, target, function (err) { if (err != null) logger.warn('Error saving complaint archive entry: ' + utils.getErrorMessage(err)) })
        })
        entry.on('data', function (chunk: Buffer) {
          extractedBytes += chunk.length
          if (extractedBytes > maxZipBytes) {
            aborted = true
            entry.unpipe(output)
            entry.destroy()
            output.destroy()
            fs.unlink(partial, () => {})
            parser.destroy(new Error('Archive is larger than ' + maxZipBytes + ' bytes'))
          }
        })
        entry.pipe(output)
      })
      pipeline(Readable.from([file.buffer]), parser, function (err) {
        if (err != null) logger.warn('Error reading complaint archive: ' + utils.getErrorMessage(err))
      })
    }
    res.status(204).end()
  } else {
    next()
  }
}

function checkUploadSize ({ file }: Request, res: Response, next: NextFunction) {
  if (file != null) {
    challengeUtils.solveIf(challenges.uploadSizeChallenge, () => { return file?.size > 100000 })
  }
  next()
}

function checkFileType ({ file }: Request, res: Response, next: NextFunction) {
  const fileType = file?.originalname.substr(file.originalname.lastIndexOf('.') + 1).toLowerCase()
  challengeUtils.solveIf(challenges.uploadTypeChallenge, () => {
    return !(fileType === 'pdf' || fileType === 'xml' || fileType === 'zip' || fileType === 'yml' || fileType === 'yaml')
  })
  next()
}

function handleXmlUpload ({ file }: Request, res: Response, next: NextFunction) {
  if (utils.endsWith(file?.originalname.toLowerCase(), '.xml')) {
    challengeUtils.solveIf(challenges.deprecatedInterfaceChallenge, () => { return true })
    res.status(410)
    next(new Error('B2B customer complaints via file upload have been deprecated for security reasons (' + file?.originalname + ')'))
    return
  }
  next()
}

function handleYamlUpload ({ file }: Request, res: Response, next: NextFunction) {
  if (utils.endsWith(file?.originalname.toLowerCase(), '.yml') || utils.endsWith(file?.originalname.toLowerCase(), '.yaml')) {
    challengeUtils.solveIf(challenges.deprecatedInterfaceChallenge, () => { return true })
    res.status(410)
    next(new Error('B2B customer complaints via file upload have been deprecated for security reasons (' + file?.originalname + ')'))
    return
  }
  res.status(204).end()
}

export {
  ensureFileIsPassed,
  handleZipFileUpload,
  checkUploadSize,
  checkFileType,
  handleXmlUpload,
  handleYamlUpload
}
