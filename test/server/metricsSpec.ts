/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import express, { type Request, type Response, type NextFunction } from 'express'
import request from 'supertest'
import * as Prometheus from 'prom-client'
import { observeFileUploadMetricsMiddleware } from '../../routes/metrics'
const expect = chai.expect

describe('metrics', () => {
  describe('observeFileUploadMetricsMiddleware', () => {
    it('should not use an arbitrary client-supplied file type as metric label', async () => {
      const app = express()
      app.post('/upload', (req: Request, res: Response, next: NextFunction) => {
        req.file = { mimetype: 'application/x-regression-' + Date.now() } as any
        next()
      }, observeFileUploadMetricsMiddleware(), (req: Request, res: Response) => { res.sendStatus(204) })

      await request(app).post('/upload').expect(204)

      const metric = await Prometheus.register.getSingleMetric('file_uploads_count')?.get()
      const labels = metric?.values.map((value) => value.labels.file_type) ?? []
      expect(labels).to.include('other')
      expect(labels.some((label) => String(label).startsWith('application/x-regression-'))).to.equal(false)
    })
  })
})
