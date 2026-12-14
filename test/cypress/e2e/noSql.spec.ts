describe('/rest/products/reviews', () => {
  beforeEach(() => {
    cy.visit('/#/search')
  })

  describe('challenge "NoSQL DoS"', () => {
    it('should not be possible to inject a command into the get route', () => {
      cy.request({ url: '/rest/products/sleep(1000)/reviews', failOnStatusCode: false })
        .its('status')
        .should('eq', 400)
    })
  })

  describe('challenge "NoSQL Exfiltration"', () => {
    beforeEach(() => {
      cy.login({ email: 'admin', password: 'admin123' })
    })

    it('should not be possible to inject into the order id and get all orders', () => {
      cy.window().then(async () => {
        const response = await fetch(`${Cypress.config('baseUrl')}/rest/track-order/%27%20%7C%7C%20true%20%7C%7C%20%27`, {
          headers: { Authorization: `Bearer ${localStorage.getItem('token')}` }
        })
        const responseJson = await response.json()
        expect(responseJson.data).to.have.length(1)
        expect(responseJson.data[0]).to.deep.equal({ orderId: 'true' })
      })
    })
  })

  describe('challenge "NoSQL Manipulation"', () => {
    beforeEach(() => {
      cy.login({ email: 'admin', password: 'admin123' })
    })

    it('should not be possible to inject a selector into the update route', () => {
      cy.window().then(async () => {
        const response = await fetch(`${Cypress.config('baseUrl')}/rest/products/reviews`, {
          method: 'PATCH',
          headers: {
            'Content-type': 'application/json',
            Authorization: `Bearer ${localStorage.getItem('token')}`
          },
          body: JSON.stringify({ id: { $ne: -1 }, message: 'NoSQL Injection!' })
        })
        expect(response.status).to.equal(400)
      })
    })
  })

  describe('challenge "Forged Review"', () => {
    beforeEach(() => {
      cy.login({ email: 'mc.safesearch', password: 'Mr. N00dles' })
    })

    it('should not be possible to edit a review of another user', () => {
      cy.window().then(async () => {
        const reviews = await (await fetch(`${Cypress.config('baseUrl')}/rest/products/1/reviews`)).json()
        const response = await fetch(`${Cypress.config('baseUrl')}/rest/products/reviews`, {
          method: 'PATCH',
          headers: {
            'Content-type': 'application/json',
            Authorization: `Bearer ${localStorage.getItem('token')}`
          },
          body: JSON.stringify({ id: reviews.data[0]._id, message: 'injected' })
        })
        expect(response.status).to.equal(403)
      })
    })
  })

  describe('challenge "Multiple Likes"', () => {
    beforeEach(() => {
      cy.login({ email: 'mc.safesearch', password: 'Mr. N00dles' })
    })

    it('should count concurrent likes of one user only once', () => {
      cy.window().then(async () => {
        const reviewsUrl = `${Cypress.config('baseUrl')}/rest/products/1/reviews`
        const headers = { 'Content-type': 'application/json', Authorization: `Bearer ${localStorage.getItem('token')}` }
        const message = `Concurrent likes ${Date.now()}`
        await fetch(reviewsUrl, { method: 'PUT', headers, body: JSON.stringify({ message }) })
        const reviews = await (await fetch(reviewsUrl, { headers })).json()
        const reviewId = reviews.data.find((review: { message: string }) => review.message === message)._id
        const like = async () => await fetch(`${Cypress.config('baseUrl')}/rest/products/reviews`, {
          method: 'POST',
          headers: {
            'Content-type': 'application/json',
            Authorization: `Bearer ${localStorage.getItem('token')}`
          },
          body: JSON.stringify({ id: reviewId })
        })
        const statuses = (await Promise.all([like(), like(), like()])).map(response => response.status)
        expect(statuses.filter(status => status === 200)).to.have.length(1)
        expect(statuses.filter(status => status === 403)).to.have.length(2)
      })
    })
  })
})
