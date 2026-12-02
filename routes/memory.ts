/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs/promises'
import { type Request, type Response, type NextFunction } from 'express'
import multer from 'multer'
import { MemoryModel } from '../models/memory'
import { UserModel } from '../models/user'

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
const JPEG_SIGNATURE = Buffer.from([0xFF, 0xD8, 0xFF])

async function removeUploadedFile (file?: Express.Multer.File) {
  if (file?.path) {
    await fs.rm(file.path, { force: true })
  }
}

async function hasImageSignature (filePath: string) {
  const handle = await fs.open(filePath, 'r')
  try {
    const header = Buffer.alloc(PNG_SIGNATURE.length)
    const { bytesRead } = await handle.read(header, 0, header.length, 0)
    const bytes = header.subarray(0, bytesRead)
    return bytes.subarray(0, PNG_SIGNATURE.length).equals(PNG_SIGNATURE) ||
      bytes.subarray(0, JPEG_SIGNATURE.length).equals(JPEG_SIGNATURE)
  } finally {
    await handle.close()
  }
}

export function verifyMemoryImage () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.file?.path && await hasImageSignature(req.file.path)) {
      next()
      return
    }
    await removeUploadedFile(req.file)
    res.status(400).json({ error: 'Uploaded file is not a valid PNG or JPEG image' })
  }
}

export function handleMemoryUploadErrors () {
  return (err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (err instanceof multer.MulterError) {
      const tooLarge = err.code === 'LIMIT_FILE_SIZE'
      res.status(tooLarge ? 413 : 400).json({ error: tooLarge ? 'File too large' : err.message })
      return
    }
    next(err)
  }
}

export function addMemory () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const record = {
      caption: req.body.caption,
      imagePath: 'assets/public/images/uploads/' + req.file?.filename,
      UserId: req.body.UserId
    }
    try {
      const memory = await MemoryModel.create(record)
      res.status(200).json({ status: 'success', data: memory })
    } catch (error) {
      await removeUploadedFile(req.file)
      throw error
    }
  }
}

export function getMemories () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const memories = await MemoryModel.findAll({ include: [UserModel] })
    res.status(200).json({ status: 'success', data: memories })
  }
}
