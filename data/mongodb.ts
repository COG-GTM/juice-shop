/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

// @ts-expect-error FIXME due to non-existing type definitions for MarsDB
import * as MarsDB from 'marsdb'

// MarsDB compiles $where selectors into a Function (SNYK-JS-MARSDB-480405), so they must never reach it
export function assertSafeSelector (selector: unknown): void {
  if (typeof selector === 'function') {
    throw new Error('Function selectors are not allowed')
  }
  if (selector === null || typeof selector !== 'object') {
    return
  }
  for (const [key, value] of Object.entries(selector)) {
    if (key === '$where') {
      throw new Error('$where selectors are not allowed')
    }
    assertSafeSelector(value)
  }
}

const Collection: new (name: string) => any = MarsDB.Collection

class SafeCollection extends Collection {
  find (query?: unknown, options?: unknown) {
    assertSafeSelector(query)
    return super.find(query, options)
  }

  findOne (query?: unknown, options?: unknown) {
    assertSafeSelector(query)
    return super.findOne(query, options)
  }

  count (query?: unknown, options?: unknown) {
    assertSafeSelector(query)
    return super.count(query, options)
  }

  ids (query?: unknown, options?: unknown) {
    assertSafeSelector(query)
    return super.ids(query, options)
  }

  update (query: unknown, modifier: unknown, options?: unknown) {
    assertSafeSelector(query)
    return super.update(query, modifier, options)
  }

  remove (query: unknown, options?: unknown) {
    assertSafeSelector(query)
    return super.remove(query, options)
  }
}

export const reviewsCollection = new SafeCollection('posts')
export const ordersCollection = new SafeCollection('orders')
