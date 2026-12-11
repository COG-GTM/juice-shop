import fs from 'node:fs'
import path from 'node:path'
import yaml from 'js-yaml'
import { type NextFunction, type Request, type Response } from 'express'

import * as accuracy from '../lib/accuracy'
import * as challengeUtils from '../lib/challengeUtils'
import logger from '../lib/logger'
import * as utils from '../lib/utils'
import { getCodeChallenges } from '../lib/codingChallenges'
import { type ChallengeKey } from 'models/challenge'

const FixesDir = 'data/static/codefixes'

interface codeFix {
  fixes: string[]
  correct: number
}

const CodeFixes = new Map<string, codeFix>()

export const readFixes = (key: string) => {
  const cached = CodeFixes.get(key)
  if (cached) {
    return cached
  }
  const files = fs.readdirSync(FixesDir)
  const fixes: string[] = []
  let correct: number = -1
  for (const file of files) {
    const metadata = /^(.+)_(\d+)(_correct)?\.\w+$/.exec(file)
    if (metadata?.[1] === key) {
      fixes.push(fs.readFileSync(`${FixesDir}/${file}`).toString())
      if (metadata[3]) {
        correct = parseInt(metadata[2], 10) - 1
      }
    }
  }

  const fixData = { fixes, correct }
  if (fixes.length > 0) {
    CodeFixes.set(key, fixData)
  }
  return fixData
}

const isCodeChallengeKey = async (key: unknown): Promise<boolean> => typeof key === 'string' && (await getCodeChallenges()).has(key)

interface FixesRequestParams {
  key: string
}

interface VerdictRequestBody {
  key: ChallengeKey
  selectedFix: number
}

export const serveCodeFixes = () => async (req: Request<FixesRequestParams, Record<string, unknown>, Record<string, unknown>>, res: Response, next: NextFunction) => {
  const key = req.params.key
  const fixData = await isCodeChallengeKey(key) ? readFixes(key) : { fixes: [], correct: -1 }
  if (fixData.fixes.length === 0) {
    res.status(404).json({
      error: 'No fixes found for the snippet!'
    })
    return
  }
  res.status(200).json({
    fixes: fixData.fixes
  })
}

export const checkCorrectFix = () => async (req: Request<Record<string, unknown>, Record<string, unknown>, VerdictRequestBody>, res: Response, next: NextFunction) => {
  const key = req.body.key
  const selectedFix = req.body.selectedFix
  const fixData = await isCodeChallengeKey(key) ? readFixes(key) : { fixes: [], correct: -1 }
  if (fixData.fixes.length === 0) {
    res.status(404).json({
      error: 'No fixes found for the snippet!'
    })
  } else {
    let explanation
    const infoFile = path.join(FixesDir, `${key}.info.yml`)
    if (fs.existsSync(infoFile)) {
      let codingChallengeInfos: any
      try {
        codingChallengeInfos = yaml.safeLoad(fs.readFileSync(infoFile, 'utf8'))
      } catch (err) {
        logger.warn(`Ignoring unreadable coding challenge info file ${infoFile}: ${utils.getErrorMessage(err)}`)
      }
      const selectedFixInfo = codingChallengeInfos?.fixes?.find(({ id }: { id: number }) => id === selectedFix + 1)
      if (selectedFixInfo?.explanation) explanation = res.__(selectedFixInfo.explanation)
    }
    if (selectedFix === fixData.correct) {
      await challengeUtils.solveFixIt(key)
      res.status(200).json({
        verdict: true,
        explanation
      })
    } else {
      accuracy.storeFixItVerdict(key, false)
      res.status(200).json({
        verdict: false,
        explanation
      })
    }
  }
}
