/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import express, { type Request, type Response, type NextFunction } from 'express'
import request from 'supertest'
import * as Prometheus from 'prom-client'
import { fileTypeLabel, observeFileUploadMetricsMiddleware } from '../../routes/metrics'

const expect = chai.expect

describe('metrics', () => {
  describe('fileTypeLabel', () => {
    it('keeps known upload file types', () => {
      expect(fileTypeLabel('application/pdf')).to.equal('application/pdf')
      expect(fileTypeLabel('image/png')).to.equal('image/png')
      expect(fileTypeLabel('image/jpg')).to.equal('image/jpg')
      expect(fileTypeLabel('multipart/x-zip')).to.equal('multipart/x-zip')
      expect(fileTypeLabel('image/avif')).to.equal('image/avif')
    })

    it('normalizes case and strips parameters', () => {
      expect(fileTypeLabel('Application/PDF; charset=utf-8')).to.equal('application/pdf')
    })

    it('maps unknown or missing file types to "other"', () => {
      expect(fileTypeLabel('x/a1')).to.equal('other')
      expect(fileTypeLabel('')).to.equal('other')
      expect(fileTypeLabel(undefined)).to.equal('other')
    })

    it('never yields more labels than the allow-list for arbitrary input', () => {
      const labels = new Set<string>()
      for (let i = 0; i < 1000; i++) {
        labels.add(fileTypeLabel(`x/a${i}`))
      }
      expect([...labels]).to.deep.equal(['other'])
    })
  })

  describe('observeFileUploadMetricsMiddleware', () => {
    async function fileTypeCounts (metricName: string) {
      const metric = Prometheus.register.getSingleMetric(metricName)
      const { values } = await metric!.get()
      return new Map(values.map(v => [v.labels.file_type as string, v.value]))
    }

    async function upload (mimetype: string, status: number) {
      const app = express()
      app.post('/upload', (req: Request, res: Response, next: NextFunction) => {
        req.file = { mimetype } as Express.Multer.File
        next()
      }, observeFileUploadMetricsMiddleware(), (req: Request, res: Response) => {
        res.sendStatus(status)
      })
      await request(app).post('/upload')
    }

    it('labels successful and failed uploads with bounded file types', async () => {
      const successBefore = await fileTypeCounts('file_uploads_count')
      const errorBefore = await fileTypeCounts('file_upload_errors')
      for (let i = 0; i < 50; i++) {
        await upload(`x/success${i}`, 204)
        await upload(`x/error${i}`, 500)
      }
      await upload('application/pdf', 204)

      const successAfter = await fileTypeCounts('file_uploads_count')
      const errorAfter = await fileTypeCounts('file_upload_errors')
      expect([...successAfter.keys()].every(label => label === 'other' || label === fileTypeLabel(label))).to.equal(true)
      expect([...errorAfter.keys()].every(label => label === 'other' || label === fileTypeLabel(label))).to.equal(true)
      expect((successAfter.get('other') ?? 0) - (successBefore.get('other') ?? 0)).to.equal(50)
      expect((errorAfter.get('other') ?? 0) - (errorBefore.get('other') ?? 0)).to.equal(50)
      expect((successAfter.get('application/pdf') ?? 0) - (successBefore.get('application/pdf') ?? 0)).to.equal(1)
    })
  })
})
