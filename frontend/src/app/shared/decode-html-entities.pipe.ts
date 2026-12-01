/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { Pipe, type PipeTransform } from '@angular/core'

// Server-side sanitization stores entities like `&amp;` and `&lt;`; decode them for text interpolation.
// A detached <textarea> parses its content as RCDATA, so markup stays literal text and nothing executes.
@Pipe({
  name: 'decodeHtmlEntities',
  pure: true,
  standalone: true
})
export class DecodeHtmlEntitiesPipe implements PipeTransform {
  transform (value: string | null | undefined): string {
    if (!value) {
      return ''
    }
    const textarea = document.createElement('textarea')
    textarea.innerHTML = value
    return textarea.value
  }
}
