/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { TestBed } from '@angular/core/testing'
import { OverlayContainer } from '@angular/cdk/overlay'
import {
  DEFAULT_DARK_THEME_CLASS,
  LIGHT_MODE_STORAGE_KEY,
  LIGHT_THEME_CLASS,
  ThemeService
} from './theme.service'

describe('ThemeService', () => {
  beforeEach(() => {
    localStorage.removeItem(LIGHT_MODE_STORAGE_KEY)
    document.body.className = DEFAULT_DARK_THEME_CLASS
  })

  afterEach(() => {
    localStorage.removeItem(LIGHT_MODE_STORAGE_KEY)
    document.body.className = DEFAULT_DARK_THEME_CLASS
  })

  it('should default to dark mode when no preference is stored', () => {
    TestBed.configureTestingModule({})
    const service = TestBed.inject(ThemeService)
    const overlay = TestBed.inject(OverlayContainer).getContainerElement()

    expect(service.isLightMode()).toBe(false)
    expect(document.body.classList.contains(DEFAULT_DARK_THEME_CLASS)).toBe(true)
    expect(document.body.classList.contains(LIGHT_THEME_CLASS)).toBe(false)
    expect(overlay.classList.contains(DEFAULT_DARK_THEME_CLASS)).toBe(false)
    expect(overlay.classList.contains(LIGHT_THEME_CLASS)).toBe(false)
  })

  it('should toggle between light-blue theme and default dark theme and persist preference', () => {
    TestBed.configureTestingModule({})
    const service = TestBed.inject(ThemeService)
    const overlay = TestBed.inject(OverlayContainer).getContainerElement()
    overlay.classList.add(LIGHT_THEME_CLASS)

    service.toggleLightMode()
    expect(service.isLightMode()).toBe(true)
    expect(document.body.classList.contains(LIGHT_THEME_CLASS)).toBe(true)
    expect(document.body.classList.contains(DEFAULT_DARK_THEME_CLASS)).toBe(false)
    expect(overlay.classList.contains(LIGHT_THEME_CLASS)).toBe(false)
    expect(localStorage.getItem(LIGHT_MODE_STORAGE_KEY)).toBe('true')

    service.toggleLightMode()
    expect(service.isLightMode()).toBe(false)
    expect(document.body.classList.contains(DEFAULT_DARK_THEME_CLASS)).toBe(true)
    expect(document.body.classList.contains(LIGHT_THEME_CLASS)).toBe(false)
    expect(overlay.classList.contains(DEFAULT_DARK_THEME_CLASS)).toBe(false)
    expect(localStorage.getItem(LIGHT_MODE_STORAGE_KEY)).toBe('false')
  })

  it('should restore light mode from localStorage on initialization', () => {
    localStorage.setItem(LIGHT_MODE_STORAGE_KEY, 'true')
    TestBed.configureTestingModule({})
    const service = TestBed.inject(ThemeService)

    expect(service.isLightMode()).toBe(true)
    expect(document.body.classList.contains(LIGHT_THEME_CLASS)).toBe(true)
  })

  it('should switch to default dark theme when initialized with a light preset', () => {
    document.body.className = 'blue-lightblue-theme'
    TestBed.configureTestingModule({})
    const service = TestBed.inject(ThemeService)

    expect(service.isLightMode()).toBe(true)
    expect(document.body.classList.contains('blue-lightblue-theme')).toBe(true)

    service.toggleLightMode()
    expect(service.isLightMode()).toBe(false)
    expect(document.body.classList.contains(DEFAULT_DARK_THEME_CLASS)).toBe(true)
    expect(document.body.classList.contains('blue-lightblue-theme')).toBe(false)

    service.toggleLightMode()
    expect(service.isLightMode()).toBe(true)
    expect(document.body.classList.contains('blue-lightblue-theme')).toBe(true)
  })
})
