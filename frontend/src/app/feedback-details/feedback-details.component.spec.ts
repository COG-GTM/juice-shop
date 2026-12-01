/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { TranslateModule } from '@ngx-translate/core'
import { MAT_DIALOG_DATA, MatDialogModule, MatDialogRef } from '@angular/material/dialog'
import { UserService } from '../Services/user.service'
import { provideHttpClientTesting } from '@angular/common/http/testing'
import { MatDividerModule } from '@angular/material/divider'
import { type ComponentFixture, TestBed } from '@angular/core/testing'

import { FeedbackDetailsComponent } from './feedback-details.component'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'

describe('FeedbackDetailsComponent', () => {
    let component: FeedbackDetailsComponent
    let fixture: ComponentFixture<FeedbackDetailsComponent>

    beforeEach(async () => {
        TestBed.configureTestingModule({
            imports: [TranslateModule.forRoot(),
                MatDividerModule,
                MatDialogModule,
                FeedbackDetailsComponent],
            providers: [
                UserService,
                { provide: MatDialogRef, useValue: {} },
                { provide: MAT_DIALOG_DATA, useValue: { productData: {} } },
                provideHttpClient(withInterceptorsFromDi()),
                provideHttpClientTesting()
            ]
        })
            .compileComponents()
    })

    beforeEach(() => {
        fixture = TestBed.createComponent(FeedbackDetailsComponent)
        component = fixture.componentInstance
        fixture.detectChanges()
    })

    it('should create', () => {
        expect(component).toBeTruthy()
    })

    it('should render a feedback comment containing markup as text', () => {
        component.feedback = '<iframe src="javascript:alert(`xss`)">'
        fixture.detectChanges()

        expect(fixture.nativeElement.querySelector('cite iframe')).toBeNull()
        expect(fixture.nativeElement.querySelector('cite').textContent).toBe('<iframe src="javascript:alert(`xss`)">')
    })

    it('should decode HTML entities stored by the server sanitizer without rendering markup', () => {
        component.feedback = 'Fish &amp; chips &lt;img src="x" onerror="alert(1)"&gt;'
        fixture.detectChanges()

        expect(fixture.nativeElement.querySelector('cite img')).toBeNull()
        expect(fixture.nativeElement.querySelector('cite').textContent).toBe('Fish & chips <img src="x" onerror="alert(1)">')
    })

    it('should leave ampersand sequences that sanitize-html does not produce untouched', () => {
        component.feedback = 'r&notary@example.com &amp;lt;'
        fixture.detectChanges()

        expect(fixture.nativeElement.querySelector('cite').textContent).toBe('r&notary@example.com &lt;')
    })
})
