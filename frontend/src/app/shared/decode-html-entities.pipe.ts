/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { Pipe, type PipeTransform } from '@angular/core'

const entities: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" }

// Reverses only the escaping sanitize-html applies, so stored text renders as typed (e.g. `&not` stays literal)
@Pipe({
  name: 'decodeHtmlEntities',
  pure: true,
  standalone: true
})
export class DecodeHtmlEntitiesPipe implements PipeTransform {
  transform (value: string | null | undefined): string {
    return value ? value.replace(/&(amp|lt|gt|quot|#39);/g, (_, entity: string) => entities[entity]) : ''
  }
}
