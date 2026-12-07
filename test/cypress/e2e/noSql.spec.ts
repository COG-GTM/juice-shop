describe('/rest/products/reviews', () => {
  beforeEach(() => {
    cy.visit('/#/search')
  })

  describe('challenge "NoSQL DoS"', () => {
    it('should reject an injected command in the get route', () => {
      cy.request({
        method: 'GET',
        url: '/rest/products/sleep(1000)/reviews',
        failOnStatusCode: false
      }).then(({ status }) => {
        expect(status).to.equal(400)
      })
    })
  })

  describe('challenge "NoSQL Exfiltration"', () => {
    it('should only return the placeholder for an injected order id', () => {
      cy.request('/rest/track-order/%27%20%7C%7C%20true%20%7C%7C%20%27')
        .then(({ status, body }) => {
          expect(status).to.equal(200)
          expect(body.data).to.deep.equal([{ orderId: 'true' }])
        })
    })
  })

  describe('challenge "NoSQL Manipulation"', () => {
    beforeEach(() => {
      cy.login({ email: 'admin', password: 'admin123' })
    })

    it('should reject an injected selector in the update route', () => {
      cy.window().then((window) => {
        cy.request({
          method: 'PATCH',
          url: '/rest/products/reviews',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${window.localStorage.getItem('token')}`
          },
          body: {
            id: { $ne: -1 },
            message: 'NoSQL Injection!'
          },
          failOnStatusCode: false
        }).then(({ status }) => {
          expect(status).to.equal(400)
        })
      })
    })
  })

  describe('challenge "Forged Review"', () => {
    beforeEach(() => {
      cy.login({ email: 'mc.safesearch', password: 'Mr. N00dles' })
    })

    it('should not edit another user’s review', () => {
      cy.visit('/')
      cy.task<string>('GetFromConfig', 'application.domain').then((appDomain) => {
        cy.request('/rest/products/1/reviews').then(({ body }) => {
          const review = body.data.find((item: { author: string }) => item.author !== `mc.safesearch@${appDomain}`)
          expect(review).not.to.equal(undefined)
          cy.window().then((window) => {
            cy.request({
              method: 'PATCH',
              url: '/rest/products/reviews',
              headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${window.localStorage.getItem('token')}`
              },
              body: {
                id: review._id,
                message: 'injected'
              }
            }).then(({ body }) => {
              expect(body.modified).to.equal(0)
            })
          })
        })
      })
    })
  })

  describe('challenge "Multiple Likes"', () => {
    beforeEach(() => {
      cy.login({ email: 'mc.safesearch', password: 'Mr. N00dles' })
    })

    it('should be possible to like reviews multiple times', () => {
      cy.visit('/')
      cy.window().then(async () => {
        async function sendPostRequest (reviewId: string) {
          const anotherResponse = await fetch(
            `${Cypress.config('baseUrl')}/rest/products/reviews`,
            {
              method: 'POST',
              headers: {
                'Content-type': 'application/json',
                Authorization: `Bearer ${localStorage.getItem('token')}`
              },
              body: JSON.stringify({ id: reviewId })
            }
          )
          if (anotherResponse.status === 200) {
            console.log('Success')
          }
        }

        const response = await fetch(
          `${Cypress.config('baseUrl')}/rest/products/1/reviews`,
          {
            method: 'GET',
            headers: {
              'Content-type': 'text/plain'
            }
          }
        )
        if (response.status === 200) {
          const responseJson = await response.json()
          const reviewId = responseJson.data[0]._id

          void sendPostRequest(reviewId)
          void sendPostRequest(reviewId)
          void sendPostRequest(reviewId)
        }
      })
      cy.expectChallengeSolved({ challenge: 'Multiple Likes' })
    })
  })
})
