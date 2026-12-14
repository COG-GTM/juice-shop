/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { UrlSegment } from '@angular/router'
import { oauthMatcher } from './app.routing'

describe('oauthMatcher', () => {
  const url = [new UrlSegment('access_token=TOKEN', {})]

  afterEach(() => {
    window.history.replaceState(null, '', '/')
  })

  it('matches a callback with the access token first', () => {
    window.history.replaceState(null, '', '/#access_token=TOKEN&state=STATE')
    expect(oauthMatcher(url)).toEqual({ consumed: url })
  })

  it('matches a callback with the state before the access token', () => {
    window.history.replaceState(null, '', '/#state=STATE&access_token=TOKEN')
    expect(oauthMatcher(url)).toEqual({ consumed: url })
  })

  it('does not match a route without an access token', () => {
    window.history.replaceState(null, '', '/#/search?q=access_token')
    expect(oauthMatcher(url)).toBeNull()
  })
})
