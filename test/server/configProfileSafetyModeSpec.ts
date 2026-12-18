/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'path'
import fs from 'fs'
import { load } from 'js-yaml'
import { expect } from 'chai'

describe('Config profile safety mode', () => {
  it('defcon33 profile should not disable safety mode', () => {
    const profile: any = load(fs.readFileSync(path.resolve(__dirname, '../../config/defcon33.yml'), 'utf8'))
    expect(profile.challenges?.safetyMode).to.not.equal('disabled')
  })
})
