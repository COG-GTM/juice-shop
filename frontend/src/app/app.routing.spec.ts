/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { UrlSegment } from '@angular/router'
import { oauthMatcher } from './app.routing'

describe('oauthMatcher', () => {
  const segments = [new UrlSegment('access_token=TOKEN', {})]

  afterEach(() => {
    window.history.replaceState(null, '', '/')
  })

  function matchesFragment (fragment: string) {
    window.history.replaceState(null, '', `/${fragment}`)
    return oauthMatcher(segments) !== null
  }

  it('matches a Google callback with access_token first', () => {
    expect(matchesFragment('#access_token=TOKEN&state=STATE')).toBe(true)
  })

  it('matches a Google callback with state first', () => {
    expect(matchesFragment('#state=STATE&access_token=TOKEN&token_type=Bearer')).toBe(true)
  })

  it('ignores app routes that carry an access_token query parameter', () => {
    expect(matchesFragment('#/search?q=x&access_token=TOKEN')).toBe(false)
  })

  it('ignores fragments without an access_token parameter', () => {
    expect(matchesFragment('#state=STATE&xaccess_token=TOKEN')).toBe(false)
    expect(matchesFragment('#/login')).toBe(false)
  })
})
