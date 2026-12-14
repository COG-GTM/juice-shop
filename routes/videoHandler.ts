/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import path from 'node:path'
import config from 'config'
import { pipeline } from 'node:stream'
import { type NextFunction, type Request, type Response } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'

import * as challengeUtils from '../lib/challengeUtils'
import { themes } from '../views/themes/themes'
import { challenges } from '../data/datacache'
import * as utils from '../lib/utils'

const entities = new Entities()

export const getVideo = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    const path = videoPath()
    let stat: fs.Stats
    try {
      stat = fs.statSync(path)
    } catch (err) {
      next(err)
      return
    }
    const fileSize = stat.size
    const range = req.headers.range
    if (range) {
      const parts = /^bytes=(\d+)-(\d*)\s*(?:,\s*(?:(?:\d+-\d*|-\d+)\s*)?)*$/.exec(range)
      const start = parts ? parseInt(parts[1], 10) : NaN
      const end = parts?.[2] ? Math.min(parseInt(parts[2], 10), fileSize - 1) : fileSize - 1
      if (isNaN(start) || start > end) {
        res.writeHead(416, { 'Content-Range': `bytes */${fileSize}` })
        res.end()
        return
      }
      const head = {
        'Content-Range': `bytes ${start}-${end}/${fileSize}`,
        'Accept-Ranges': 'bytes',
        'Content-Length': (end - start) + 1,
        'Content-Location': '/assets/public/videos/owasp_promo.mp4',
        'Content-Type': 'video/mp4'
      }
      res.writeHead(206, head)
      pipeline(fs.createReadStream(path, { start, end }), res, () => {})
    } else {
      const head = {
        'Content-Length': fileSize,
        'Content-Type': 'video/mp4'
      }
      res.writeHead(200, head)
      pipeline(fs.createReadStream(path), res, () => {})
    }
  }
}

let promotionPage: string | undefined

export const promotionVideo = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    renderPromotionPage().then(page => {
      const subs = getSubsFromFile()
      challengeUtils.solveIf(challenges.videoXssChallenge, () => { return utils.contains(subs, '</script><script>alert(`xss`)</script>') })
      res.send(page.replace('<script id="subtitle"></script>', () => '<script id="subtitle" type="text/vtt" data-label="English" data-lang="en">' + escapeScriptText(subs) + '</script>'))
    }).catch(next)
  }
}

async function renderPromotionPage () {
  if (promotionPage === undefined) {
    let template = await fs.promises.readFile('views/promotionVideo.pug', 'utf8')
    const themeKey = config.get<string>('application.theme') as keyof typeof themes
    const theme = themes[themeKey] || themes['bluegrey-lightgreen']
    template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
    template = template.replace(/_favicon_/g, utils.extractFilename(config.get('application.favicon')))
    template = template.replace(/_bgColor_/g, theme.bgColor)
    template = template.replace(/_textColor_/g, theme.textColor)
    template = template.replace(/_navColor_/g, theme.navColor)
    template = template.replace(/_primLight_/g, theme.primLight)
    template = template.replace(/_primDark_/g, theme.primDark)
    const pug = (await import('pug')).default
    promotionPage = pug.compile(template)()
  }
  return promotionPage
}

function escapeScriptText (text: string) {
  return text.replace(/<(\/script|!--)/gi, '<\\$1')
}

function getSubsFromFile () {
  const subtitles = config.get<string>('application.promotion.subtitles') ?? 'owasp_promo.vtt'
  const videosFolder = path.resolve('frontend/dist/frontend/assets/public/videos')
  const file = path.resolve(videosFolder, utils.isUrl(subtitles) ? utils.extractFilename(subtitles) : subtitles)
  if (!file.startsWith(videosFolder + path.sep)) {
    throw new Error('Subtitles file must be inside the videos folder')
  }
  return fs.readFileSync(file, 'utf8')
}

function videoPath () {
  if (config.get<string>('application.promotion.video') !== null) {
    const video = utils.extractFilename(config.get<string>('application.promotion.video'))
    return 'frontend/dist/frontend/assets/public/videos/' + video
  }
  return 'frontend/dist/frontend/assets/public/videos/owasp_promo.mp4'
}
