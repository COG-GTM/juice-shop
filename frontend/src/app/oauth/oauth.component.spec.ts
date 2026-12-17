/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { TranslateModule } from '@ngx-translate/core'
import { MatIconModule } from '@angular/material/icon'
import { MatCheckboxModule } from '@angular/material/checkbox'
import { MatFormFieldModule } from '@angular/material/form-field'
import { MatCardModule } from '@angular/material/card'
import { MatInputModule } from '@angular/material/input'

import { provideHttpClientTesting } from '@angular/common/http/testing'
import { RouterTestingModule } from '@angular/router/testing'

import { OAuthComponent } from './oauth.component'
import { LoginComponent } from '../login/login.component'
import { ReactiveFormsModule } from '@angular/forms'
import { ActivatedRoute } from '@angular/router'
import { MatTooltipModule } from '@angular/material/tooltip'
import { of, throwError } from 'rxjs'
import { UserService } from '../Services/user.service'
import { CookieModule } from 'ngy-cookie'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'

describe('OAuthComponent', () => {
    let component: OAuthComponent
    let fixture: ComponentFixture<OAuthComponent>
    let userService: any

    beforeEach(async () => {
        userService = {
            oauthLogin: vi.fn().mockName("UserService.oauthLogin"),
            login: vi.fn().mockName("UserService.login"),
            save: vi.fn().mockName("UserService.save")
        }
        userService.oauthLogin.mockReturnValue(of({ token: 'TOKEN', bid: 1 }))
        userService.login.mockReturnValue(of({}))
        userService.save.mockReturnValue(of({}))
        sessionStorage.setItem('oauthState', 'STATE')
        userService.isLoggedIn = {
            next: vi.fn().mockName("userService.isLoggedIn.next")
        }
        userService.isLoggedIn.next.mockReturnValue({})

        TestBed.configureTestingModule({
            imports: [RouterTestingModule.withRoutes([
                    { path: 'login', component: LoginComponent }
                ]),
                ReactiveFormsModule,
                CookieModule.forRoot(),
                TranslateModule.forRoot(),
                MatInputModule,
                MatIconModule,
                MatCardModule,
                MatFormFieldModule,
                MatCheckboxModule,
                MatTooltipModule,
                OAuthComponent, LoginComponent],
            providers: [
                { provide: ActivatedRoute, useValue: { snapshot: { data: { params: '?alt=json&access_token=TEST&state=STATE' } } } },
                { provide: UserService, useValue: userService },
                provideHttpClient(withInterceptorsFromDi()),
                provideHttpClientTesting()
            ]
        })
            .compileComponents()
    })

    beforeEach(() => {
        fixture = TestBed.createComponent(OAuthComponent)
        component = fixture.componentInstance
        fixture.detectChanges()
    })

    it('should create', () => {
        expect(component).toBeTruthy()
    })

    it('exchanges the Google access token with the server for a session', () => {
        expect(userService.oauthLogin).toHaveBeenCalledWith('TEST')
        expect(localStorage.getItem('token')).toBe('TOKEN')
        expect(sessionStorage.getItem('bid')).toBe('1')
    })

    it('never derives a password or uses the password login endpoint', () => {
        sessionStorage.setItem('oauthState', 'STATE')
        component.ngOnInit()
        expect(userService.save).not.toHaveBeenCalled()
        expect(userService.login).not.toHaveBeenCalled()
    })

    it('rejects the redirect when the state does not match', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        userService.oauthLogin.mockClear()
        sessionStorage.setItem('oauthState', 'OTHER')
        component.ngOnInit()
        expect(userService.oauthLogin).not.toHaveBeenCalled()
        expect(localStorage.getItem('token')).toBeNull()
    })

    it('rejects the redirect when no state was stored', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        userService.oauthLogin.mockClear()
        component.ngOnInit()
        expect(userService.oauthLogin).not.toHaveBeenCalled()
    })

    it('removes authentication token and basket id on failed OAuth login attempt', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        sessionStorage.setItem('oauthState', 'STATE')
        userService.oauthLogin.mockReturnValue(throwError(() => ({ error: 'Error' })))
        component.ngOnInit()
        expect(localStorage.getItem('token')).toBeNull()
        expect(sessionStorage.getItem('bid')).toBeNull()
    })

    it('stores the temporary token when the account requires a second factor', () => {
        sessionStorage.setItem('oauthState', 'STATE')
        userService.oauthLogin.mockReturnValue(throwError(() => ({ error: { status: 'totp_token_required', data: { tmpToken: 'TMP' } } })))
        component.ngOnInit()
        expect(localStorage.getItem('totp_tmp_token')).toBe('TMP')
    })
})
