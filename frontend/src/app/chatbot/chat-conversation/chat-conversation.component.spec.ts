/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { TranslateModule } from '@ngx-translate/core'
import { ActivatedRoute } from '@angular/router'
import { ChatConversationComponent } from './chat-conversation.component'
import { ChatService } from '../../Services/chat.service'
import { ConversationStorageService } from '../../Services/conversation-storage.service'
import { ConfigurationService } from '../../Services/configuration.service'
import { UserService } from '../../Services/user.service'
import { LoginGuard } from '../../app.guard'
import { CookieService } from 'ngy-cookie'
import { of } from 'rxjs'
import { ChatInputBoxComponent } from '../chat-input-box/chat-input-box.component'

describe('ChatConversationComponent', () => {
    let component: ChatConversationComponent
    let fixture: ComponentFixture<ChatConversationComponent>
    let chatService: any
    let conversationStorage: any
    let configurationService: any
    let userService: any
    let loginGuard: any
    let cookieService: any

    beforeEach(() => {
        chatService = {
            streamMessages: vi.fn().mockName("ChatService.streamMessages")
        }
        conversationStorage = {
            getById: vi.fn().mockName("ConversationStorageService.getById"),
            save: vi.fn().mockName("ConversationStorageService.save"),
            generateTitle: vi.fn().mockName("ConversationStorageService.generateTitle")
        }
        conversationStorage.getById.mockReturnValue(undefined)
        conversationStorage.generateTitle.mockImplementation((msg: string) => msg.substring(0, 50))
        configurationService = {
            getApplicationConfiguration: vi.fn().mockName("ConfigurationService.getApplicationConfiguration")
        }
        configurationService.getApplicationConfiguration.mockReturnValue(of({ application: { chatBot: { name: 'Juicy', avatar: 'JuicyBot.png' } } } as any))
        userService = {
            whoAmI: vi.fn().mockName("UserService.whoAmI")
        }
        loginGuard = {
            tokenDecode: vi.fn().mockName("LoginGuard.tokenDecode")
        }
        cookieService = {
            get: vi.fn().mockName("CookieService.get"),
            put: vi.fn().mockName("CookieService.put")
        }

        TestBed.configureTestingModule({
            imports: [
                TranslateModule.forRoot(),
                ChatConversationComponent
            ],
            providers: [
                { provide: ChatService, useValue: chatService },
                { provide: ConversationStorageService, useValue: conversationStorage },
                { provide: ConfigurationService, useValue: configurationService },
                { provide: UserService, useValue: userService },
                { provide: LoginGuard, useValue: loginGuard },
                { provide: CookieService, useValue: cookieService },
                {
                    provide: ActivatedRoute,
                    useValue: {
                        snapshot: {
                            params: { id: '1234567890_abcdefgh' },
                            queryParams: {}
                        }
                    }
                }
            ]
        }).compileComponents()

        fixture = TestBed.createComponent(ChatConversationComponent)
        component = fixture.componentInstance
        fixture.detectChanges()
    })

    it('should create', () => {
        expect(component).toBeTruthy()
    })

    it('should show chat header', () => {
        const header = fixture.nativeElement.querySelector('.chat-header')
        expect(header).toBeTruthy()
    })

    it('should not send when content is empty', async () => {
        await component.sendMessage('')
        expect(component.messages().length).toBe(0)
    })

    it('should not send when already loading', async () => {
        component.isLoading.set(true)
        await component.sendMessage('Hello')
        expect(component.messages().length).toBe(0)
    })

    it('should add user message on send', async () => {
        async function* emptyStream() { }
        chatService.streamMessages.mockReturnValue(emptyStream())

        await component.sendMessage('Hello')

        expect(component.messages()[0].role).toBe('user')
        expect(component.messages()[0].content).toBe('Hello')
    })

    it('should add assistant message placeholder on send', async () => {
        async function* emptyStream() { }
        chatService.streamMessages.mockReturnValue(emptyStream())

        await component.sendMessage('Hello')

        expect(component.messages()[1].role).toBe('assistant')
    })

    it('should only send the most recent 50 messages', async () => {
        async function* emptyStream() { }
        chatService.streamMessages.mockReturnValue(emptyStream())
        component.messages.set(Array.from({ length: 60 }, (_, i) => ({ role: i % 2 === 0 ? 'user' : 'assistant', content: `${i}` })))

        await component.sendMessage('Hello')

        const sent = chatService.streamMessages.mock.calls[0][0]
        expect(sent.length).toBe(50)
        expect(sent[sent.length - 1].content).toBe('Hello')
    })

    it('should only send recent history within the character budget', async () => {
        async function* emptyStream() { }
        chatService.streamMessages.mockReturnValue(emptyStream())
        component.messages.set([
            { role: 'user', content: 'oldest' },
            { role: 'assistant', content: 'a'.repeat(9000) },
            ...Array.from({ length: 5 }, (_, i) => ({ role: (i % 2 === 0 ? 'user' : 'assistant') as 'user' | 'assistant', content: `${i}`.repeat(7000) }))
        ])

        await component.sendMessage('Hello')

        const sent = chatService.streamMessages.mock.calls[0][0]
        expect(sent.map(m => m.content)).toEqual(['1'.repeat(7000), '2'.repeat(7000), '3'.repeat(7000), '4'.repeat(7000), 'Hello'])
    })

    it('should still send an oversized prompt as the last message', async () => {
        async function* emptyStream() { }
        chatService.streamMessages.mockReturnValue(emptyStream())
        component.messages.set([{ role: 'user', content: 'Hi' }, { role: 'assistant', content: 'Hello' }])

        await component.sendMessage('x'.repeat(9000))

        const sent = chatService.streamMessages.mock.calls[0][0]
        expect(sent[sent.length - 1].content).toBe('x'.repeat(9000))
    })

    it('should clear message input after sending', async () => {
        async function* emptyStream() { }
        chatService.streamMessages.mockReturnValue(emptyStream())

        component.messageInput.set('Hello')
        await component.sendMessage('Hello')

        expect(component.messageInput()).toBe('')
    })

    it('should set isLoading during stream and clear after', async () => {
        async function* emptyStream() { }
        chatService.streamMessages.mockReturnValue(emptyStream())

        const promise = component.sendMessage('Hello')
        expect(component.isLoading()).toBe(true)

        await promise
        expect(component.isLoading()).toBe(false)
    })

    it('should accumulate streamed content in assistant message', async () => {
        async function* contentStream() {
            yield { deltaContent: 'Hello ' }
            yield { deltaContent: 'world' }
        }
        chatService.streamMessages.mockReturnValue(contentStream())

        await component.sendMessage('Hi')

        expect(component.messages()[1].content).toBe('Hello world')
    })

    it('should accumulate tool calls in assistant message', async () => {
        const toolCall = { id: '1', type: 'function', function: { name: 'test', arguments: '{}' } }
        async function* toolStream() {
            yield { deltaToolCalls: [toolCall] }
        }
        chatService.streamMessages.mockReturnValue(toolStream())

        await component.sendMessage('Hi')

        expect(component.messages()[1].tool_calls).toEqual([toolCall])
    })

    it('should persist conversation after stream completes', async () => {
        async function* emptyStream() { }
        chatService.streamMessages.mockReturnValue(emptyStream())

        await component.sendMessage('Hello')

        expect(conversationStorage.save).toHaveBeenCalled()
    })

    it('should load existing conversation on init', () => {
        conversationStorage.getById.mockReturnValue({
            id: '1234567890_abcdefgh',
            title: 'Test',
            messages: [{ role: 'user', content: 'Hi' }, { role: 'assistant', content: 'Hello!' }],
            createdAt: 1000,
            updatedAt: 2000
        })

        component.ngOnInit()

        expect(component.messages().length).toBe(2)
        expect(component.messages()[0].content).toBe('Hi')
    })

    it('should focus chat input after sending a message', async () => {
        async function* emptyStream() { }
        chatService.streamMessages.mockReturnValue(emptyStream())

        const chatInputDebug = fixture.debugElement.query((de) => de.componentInstance instanceof ChatInputBoxComponent)
        const chatInputComponent = chatInputDebug.componentInstance as ChatInputBoxComponent
        vi.spyOn(chatInputComponent, 'focus')

        await component.sendMessage('Hello')

        expect(chatInputComponent.focus).toHaveBeenCalled()
    })

    it('should refocus chat input after stream completes', async () => {
        async function* contentStream() {
            yield { deltaContent: 'Hi there' }
        }
        chatService.streamMessages.mockReturnValue(contentStream())

        const chatInputDebug = fixture.debugElement.query((de) => de.componentInstance instanceof ChatInputBoxComponent)
        const chatInputComponent = chatInputDebug.componentInstance as ChatInputBoxComponent
        vi.spyOn(chatInputComponent, 'focus')

        await component.sendMessage('Hello')

        expect(chatInputComponent.focus).toHaveBeenCalledTimes(2)
    })
    it('should initialize showToolCalls based on cookie only', () => {
        cookieService.get.mockReturnValue('true')
        component.ngOnInit()
        expect(component.showToolCalls()).toBe(true)

        cookieService.get.mockReturnValue('false')
        component.ngOnInit()
        expect(component.showToolCalls()).toBe(false)
    })
})
