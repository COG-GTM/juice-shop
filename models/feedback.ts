/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

/* jslint node: true */
import * as utils from '../lib/utils'
import * as challengeUtils from '../lib/challengeUtils'
import {
  Model,
  type InferAttributes,
  type InferCreationAttributes,
  DataTypes,
  type CreationOptional,
  type Sequelize
} from 'sequelize'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'

// Mirrors the non-recursive tag stripping of sanitize-html 1.4.2 so the challenge stays detectable.
// Single forward scan so malformed input (e.g. many unclosed <script> tags) stays linear.
const stripTagsOnce = (html: string) => {
  const tag = /<(\/?)([a-z][^\s/<>]*)(?:[\s/][^<>]*)?>/gi
  const unclosed = new Set<string>()
  let out = ''
  let last = 0
  let match: RegExpExecArray | null
  while ((match = tag.exec(html)) !== null) {
    out += html.slice(last, match.index)
    last = tag.lastIndex
    const name = match[2].toLowerCase()
    if (match[1] === '' && (name === 'script' || name === 'style') && !unclosed.has(name)) {
      const close = new RegExp(`</${name}\\s*>`, 'gi')
      close.lastIndex = last
      if (close.exec(html) !== null) {
        last = tag.lastIndex = close.lastIndex
      } else {
        unclosed.add(name)
      }
    }
  }
  return out + html.slice(last)
}

class Feedback extends Model<
InferAttributes<Feedback>,
InferCreationAttributes<Feedback>
> {
  declare UserId: number | null
  declare id: CreationOptional<number>
  declare comment: string
  declare rating: number
}
const FeedbackModelInit = (sequelize: Sequelize) => {
  Feedback.init(
    {
      UserId: {
        type: DataTypes.INTEGER
      },
      id: {
        type: DataTypes.INTEGER,
        primaryKey: true,
        autoIncrement: true
      },
      comment: {
        type: DataTypes.STRING,
        set (comment: string) {
          if (utils.isChallengeEnabled(challenges.persistedXssFeedbackChallenge)) {
            challengeUtils.solveIf(challenges.persistedXssFeedbackChallenge, () => {
              return utils.contains(
                stripTagsOnce(comment),
                '<iframe src="javascript:alert(`xss`)">'
              )
            })
          }
          this.setDataValue('comment', security.sanitizeSecure(comment))
        }
      },
      rating: {
        type: DataTypes.INTEGER,
        allowNull: false,
        set (rating: number) {
          this.setDataValue('rating', rating)
          challengeUtils.solveIf(challenges.zeroStarsChallenge, () => {
            return Number(rating) === 0
          })
        }
      }
    },
    {
      tableName: 'Feedbacks',
      sequelize
    }
  )
}

export { Feedback as FeedbackModel, FeedbackModelInit }
