describe('/#/basket', () => {
  describe('as admin', () => {
    beforeEach(() => {
      cy.login({ email: 'admin', password: 'admin123' })
    })

    describe('challenge "negativeOrder"', () => {
      it('should not be possible to update a basket to a negative quantity via the Rest API', () => {
        cy.window().then((win) => {
          cy.request({
            url: '/api/BasketItems/1',
            method: 'PUT',
            failOnStatusCode: false,
            headers: { Authorization: `Bearer ${win.localStorage.getItem('token')}` },
            body: { quantity: -100000 }
          }).its('status').should('eq', 400)
        })
        cy.visit('/#/order-summary')

        cy.get('mat-cell.mat-column-quantity > span')
          .first()
          .invoke('text')
          .should('not.match', /-/)
      })

      it('should not be possible to place an order with a negative total amount', () => {
        cy.expectChallengeUnsolved({ challenge: 'Payback Time' })
      })
    })

    describe('challenge "basketAccessChallenge"', () => {
      it('should not be possible to access the basket of another user', () => {
        cy.window().then((win) => {
          cy.request({
            url: '/rest/basket/3',
            failOnStatusCode: false,
            headers: { Authorization: `Bearer ${win.localStorage.getItem('token')}` }
          }).its('status').should('eq', 403)
        })
        cy.expectChallengeUnsolved({ challenge: 'View Basket' })
      })
    })

    describe('challenge "basketManipulateChallenge"', () => {
      it('should not be possible to put a product into the basket of another user', () => {
        cy.window().then((win) => {
          cy.request({
            url: '/api/BasketItems/',
            method: 'POST',
            failOnStatusCode: false,
            headers: {
              'Content-type': 'application/json',
              Authorization: `Bearer ${win.localStorage.getItem('token')}`
            },
            body: '{ "ProductId": 14,"BasketId":"1","quantity":1,"BasketId":"2" }'
          }).its('status').should('eq', 400)
          cy.request({
            url: '/api/BasketItems/',
            method: 'POST',
            failOnStatusCode: false,
            headers: { Authorization: `Bearer ${win.localStorage.getItem('token')}` },
            body: { ProductId: 14, BasketId: '2', quantity: 1 }
          }).its('status').should('eq', 401)
        })
        cy.expectChallengeUnsolved({ challenge: 'Manipulate Basket' })
      })
    })
  })

  describe('as jim', () => {
    beforeEach(() => {
      cy.login({ email: 'jim', password: 'ncc-1701' })
    })
    describe('challenge "manipulateClock"', () => {
      it('should not be possible to place an order with the expired WMNSDY2019 coupon', () => {
        cy.window().then((win) => {
          const headers = { Authorization: `Bearer ${win.localStorage.getItem('token')}` }
          const bid = win.sessionStorage.getItem('bid')
          cy.request({
            url: '/api/BasketItems/',
            method: 'POST',
            headers,
            body: { BasketId: bid, ProductId: 1, quantity: 1 }
          })
          cy.request({
            url: `/rest/basket/${bid}/checkout`,
            method: 'POST',
            headers,
            body: {
              couponData: btoa(`WMNSDY2019-${new Date('March 08, 2019 00:00:00').getTime()}`),
              orderDetails: { paymentId: 'wallet' }
            }
          }).its('status').should('eq', 200)
        })
        cy.expectChallengeUnsolved({ challenge: 'Expired Coupon' })
      })
    })

    describe('challenge "forgedCoupon"', () => {
      it('should be able to access file /ftp/coupons_2013.md.bak with poison null byte attack', () => {
        cy.request(`${Cypress.config('baseUrl')}/ftp/coupons_2013.md.bak%2500.md`)
      })

      it('should be possible to add a product in the basket', () => {
        cy.window().then(async () => {
          const response = await fetch(
            `${Cypress.config('baseUrl')}/api/BasketItems/`,
            {
              method: 'POST',
              cache: 'no-cache',
              headers: {
                'Content-type': 'application/json',
                Authorization: `Bearer ${localStorage.getItem('token')}`
              },
              body: JSON.stringify({
                BasketId: `${sessionStorage.getItem('bid')}`,
                ProductId: 1,
                quantity: 1
              })
            }
          )
          if (response.status === 201) {
            console.log('Success')
          }
        })
      })

      it('should be possible to enter a coupon that gives an 80% discount', () => {
        cy.window().then(() => {
          window.localStorage.couponPanelExpanded = false
        })

        cy.visit('/#/payment/shop')
        cy.get('#collapseCouponElement').click()
        cy.task<string>('GenerateCoupon', 90).then((coupon: string) => {
          cy.get('#coupon').type(coupon)
          cy.get('#applyCouponButton').click()
        })
      })

      it('should be possible to place an order with a forged coupon', () => {
        cy.window().then((win) => {
          win.sessionStorage.setItem('paymentId', 'wallet')
        })
        cy.visit('/#/order-summary')
        cy.get('#checkoutButton').click()
        cy.expectChallengeSolved({ challenge: 'Forged Coupon' })
      })
    })
  })
})
