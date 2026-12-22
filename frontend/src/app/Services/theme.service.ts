/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { DOCUMENT } from '@angular/common'
import { OverlayContainer } from '@angular/cdk/overlay'
import { Injectable, inject } from '@angular/core'
import { BehaviorSubject, type Observable } from 'rxjs'

export const LIGHT_THEME_CLASS = 'light-blue-theme'
export const DEFAULT_DARK_THEME_CLASS = 'bluegrey-lightgreen-theme'
export const LIGHT_MODE_STORAGE_KEY = 'juice-shop-light-mode'
const LIGHT_THEME_CLASSES = new Set([
  'deeppurple-amber-theme',
  'indigo-pink-theme',
  'blue-lightblue-theme',
  'deeporange-indigo-theme',
  LIGHT_THEME_CLASS
])

@Injectable({
  providedIn: 'root'
})
export class ThemeService {
  private readonly document = inject(DOCUMENT)
  private readonly overlayContainer = inject(OverlayContainer)
  private readonly defaultDarkThemeClass: string
  private readonly defaultLightThemeClass: string
  private readonly lightModeSubject = new BehaviorSubject<boolean>(false)

  public readonly isLightMode$: Observable<boolean> = this.lightModeSubject.asObservable()

  constructor () {
    const initialThemeClass = this.getBodyThemeClass()
    const isInitialLight = initialThemeClass !== undefined && LIGHT_THEME_CLASSES.has(initialThemeClass)
    this.defaultDarkThemeClass = (initialThemeClass && !isInitialLight)
      ? initialThemeClass
      : DEFAULT_DARK_THEME_CLASS
    this.defaultLightThemeClass = isInitialLight ? initialThemeClass : LIGHT_THEME_CLASS

    const stored = this.readStoredPreference()
    if (stored !== null) {
      this.applyTheme(stored)
    } else {
      this.applyTheme(isInitialLight)
    }
  }

  isLightMode (): boolean {
    return this.lightModeSubject.value
  }

  toggleLightMode (): void {
    this.setLightMode(!this.lightModeSubject.value)
  }

  setLightMode (enabled: boolean): void {
    this.writeStoredPreference(enabled)
    this.applyTheme(enabled)
  }

  private applyTheme (enabled: boolean): void {
    const targetClass = enabled ? this.defaultLightThemeClass : this.defaultDarkThemeClass
    this.replaceThemeClass(this.document.body.classList, targetClass)
    this.clearThemeClasses(this.overlayContainer.getContainerElement().classList)
    this.lightModeSubject.next(enabled)
  }

  private getBodyThemeClass (): string | undefined {
    return Array.from(this.document.body.classList).find((cls) => cls.endsWith('-theme'))
  }

  private clearThemeClasses (classList: DOMTokenList): void {
    const existingThemeClasses = Array.from(classList).filter((cls) => cls.endsWith('-theme'))
    for (const cls of existingThemeClasses) {
      classList.remove(cls)
    }
  }

  private replaceThemeClass (classList: DOMTokenList, targetClass: string): void {
    const existingThemeClasses = Array.from(classList).filter((cls) => cls.endsWith('-theme'))
    for (const cls of existingThemeClasses) {
      if (cls !== targetClass) {
        classList.remove(cls)
      }
    }
    classList.add(targetClass)
  }

  private readStoredPreference (): boolean | null {
    try {
      const value = localStorage.getItem(LIGHT_MODE_STORAGE_KEY)
      if (value === 'true') {
        return true
      }
      if (value === 'false') {
        return false
      }
      return null
    } catch {
      return null
    }
  }

  private writeStoredPreference (enabled: boolean): void {
    try {
      localStorage.setItem(LIGHT_MODE_STORAGE_KEY, String(enabled))
    } catch {
      // Ignore storage errors in restricted environments
    }
  }
}
