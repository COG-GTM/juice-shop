/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'

export interface UploadFile {
  originalname: string
  mimetype?: string
  size: number
}

export interface UploadPolicy {
  allowedTypes: Record<string, readonly string[]>
  maxSize: number
}

export type UploadRejectionReason = 'missing' | 'size' | 'extension' | 'mimetype'

export type UploadValidationResult =
  | { valid: true, extension: string }
  | { valid: false, reason: UploadRejectionReason, message: string }

export const MAX_UPLOAD_SIZE = 100000

export const ALLOWED_UPLOAD_TYPES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  pdf: ['application/pdf'],
  xml: ['application/xml', 'text/xml'],
  zip: ['application/zip', 'application/x-zip-compressed', 'multipart/x-zip'],
  yml: ['application/yaml', 'application/x-yaml', 'text/yaml', 'text/x-yaml'],
  yaml: ['application/yaml', 'application/x-yaml', 'text/yaml', 'text/x-yaml']
})

export const defaultUploadPolicy: UploadPolicy = Object.freeze({
  allowedTypes: ALLOWED_UPLOAD_TYPES,
  maxSize: MAX_UPLOAD_SIZE
})

export function getFileExtension (filename: string) {
  return path.extname(filename).slice(1).toLowerCase()
}

export function validateUpload (file: UploadFile | null | undefined, policy: UploadPolicy = defaultUploadPolicy): UploadValidationResult {
  if (file == null || typeof file.originalname !== 'string' || file.originalname === '') {
    return { valid: false, reason: 'missing', message: 'File is not passed' }
  }
  if (!Number.isFinite(file.size) || file.size < 0 || file.size > policy.maxSize) {
    return { valid: false, reason: 'size', message: `File size must not exceed ${policy.maxSize} bytes` }
  }
  const extension = getFileExtension(file.originalname)
  const allowedMimeTypes = Object.prototype.hasOwnProperty.call(policy.allowedTypes, extension) ? policy.allowedTypes[extension] : undefined
  if (extension === '' || allowedMimeTypes == null) {
    return { valid: false, reason: 'extension', message: `File type is not allowed (allowed: ${Object.keys(policy.allowedTypes).join(', ')})` }
  }
  const mimetype = file.mimetype?.split(';')[0].trim().toLowerCase()
  if (mimetype == null || !allowedMimeTypes.includes(mimetype)) {
    return { valid: false, reason: 'mimetype', message: `MIME type ${file.mimetype ?? '(none)'} does not match .${extension} file` }
  }
  return { valid: true, extension }
}
