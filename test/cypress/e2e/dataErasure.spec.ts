describe('/dataerasure', () => {
  beforeEach(() => {
    cy.login({ email: 'admin', password: 'admin123' })
  })

  describe('challenge "lfr"', () => {
    it('should not be possible to perform local file read attack using the browser', () => {
      cy.window().then(async () => {
        const params = 'layout=../package.json'

        const response = await fetch(`${Cypress.config('baseUrl')}/dataerasure`, {
          method: 'POST',
          cache: 'no-cache',
          headers: {
            'Content-type': 'application/x-www-form-urlencoded'
          },
          body: params
        })
        expect(response.status).to.not.equal(200)
        expect(await response.text()).to.not.contain('"name": "juice-shop"')
      })
      cy.visit('/')
      cy.expectChallengeNotSolved({ challenge: 'Local File Read' })
    })
  })
})
